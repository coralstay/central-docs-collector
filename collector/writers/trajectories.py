# ---
# title: collector/writers/trajectories.py
# description: L4 AI 세션 실행 궤적(trajectories/) 380KB 분할 마크다운·JSONL·README 라이터 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 trajectories.py는 9-튜플(header_meta)·5-튜플(state)·4-튜플(role_counts) 익명 위치 파라미터와
#   비타입 18-키 딕셔너리 반환으로 심각한 Connascence of Position/Meaning을 유발했고 CC=14를 초과했다.
#   또한 _build_session_blocks()가 비표준 role('thought'/'system' 등) 입력 시 index 미증가 무한 루프에 빠졌다.
#   SessionRoleCounts·SessionArchiveMeta·_TrajectoryWriterState·_SessionPartHeader 모델 및 역할 폴백 분기로 해소한다.
#   참고 도서: 리팩터링 2판 Ch.6-7 (Introduce Parameter Object·Replace Primitive with Object),
#   소프트웨어 아키텍처 The Hard Parts (Connascence 축소), Code Complete 2 Ch.7-8, 레거시코드활용전략 (경계 검증).
#   참고 표준: CWE-22, Bouzenia & Pradel (2025, arXiv:2506.18824), ISO/IEC 25010:2023,
#   ISO/IEC/IEEE 29119-4:2021 (Invalid-Input Partitioning), ISTQB CTFL v4.0.1.
# [동작] 세션별 trajectories/data/<sid>.jsonl, 380KB 이하 분할 sessions/<tool>/*.md, trajectories/README.md를
#   원자적으로 기록하고 저장소 버킷별 SessionArchiveMeta 맵을 반환한다(비표준 role도 종료 보장 렌더링).
# [확인] test_central_docs_collector.py, test_behavioral_quality.py (EC-04·EC-26·MR-4),
#   test_unit_writers_ops_and_facade.py (비표준 role 무한 루프 방지 회귀)로 검증한다.
# [한계] 입력 TrajectoryEvent는 호출자에서 정화 완료된 상태로 전달된다고 가정한다.
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from collector.buckets import resolve_repo_bucket, sanitize_bucket_path
from collector.config import ISO_DATE_RE, SHOWCASE_MAX_MD_BYTES
from collector.filesystem import prune_stale_tree, write_text_atomic_if_changed
from collector.markdown import (
    build_part_navigation_bar,
    escape_md_table,
    pack_sized_blocks,
    split_text_by_utf8_bytes,
    wrap_markdown_code_block,
)
from collector.models import SessionArchiveMeta, SessionRoleCounts, TrajectoryEvent
from collector.path_security import ensure_safe_dir_under_root, scoped_write_security
from collector.runtime import RuntimeContext
from collector.text_utils import format_size


@dataclass
class _TrajectoryWriterState:
    """세션 아카이브 기록 루프의 공유 가변 상태 Parameter Object (5-튜플 대체)."""

    max_body_bytes: int
    keep_trajectory_files: set[Path]
    used_jsonl_names: set[str]
    used_session_stems: set[tuple[str, str]]
    home_dir: Path


@dataclass(frozen=True)
class _SessionPartHeader:
    """분할 세션 마크다운 상단 메타데이터 Parameter Object (9-튜플 대체)."""

    session_id: str
    short_id: str
    tool_name: str
    bucket: str
    project: str
    first_timestamp: str
    last_timestamp: str
    jsonl_name: str
    jsonl_size: int
    role_counts: SessionRoleCounts


def _safe_date_prefix(timestamp_iso: str) -> str:  # ---- 1
    """timestamp_iso 앞 10자리가 엄격한 YYYY-MM-DD 형식일 때만 채택하고 아니면 'unknown'을 반환한다 (EC-04)."""
    candidate = timestamp_iso[:10]
    return candidate if ISO_DATE_RE.match(candidate) else "unknown"


def _count_session_roles(session_events: list[TrajectoryEvent]) -> SessionRoleCounts:
    """세션 이벤트 목록의 4개 역할(user/assistant/tool_call/tool_result) 건수를 단일 패스로 집계한다."""
    counts = {"user": 0, "assistant": 0, "tool_call": 0, "tool_result": 0}
    for event in session_events:
        if event.role in counts:
            counts[event.role] += 1
    return SessionRoleCounts(
        user=counts["user"], assistant=counts["assistant"],
        tool_call=counts["tool_call"], tool_result=counts["tool_result"],
    )


def _render_exec_group_details(exec_group: list[TrajectoryEvent]) -> str:
    """연속된 tool_call/tool_result 그룹을 단일 접이식 <details> 마크다운 블록으로 렌더링한다."""
    tool_counts: dict[str, int] = {}
    for group_event in exec_group:
        if group_event.role == "tool_call":
            tool_counts[group_event.tool_name] = tool_counts.get(group_event.tool_name, 0) + 1
    if tool_counts:
        summary_tags = ", ".join(
            f"`{name}`×{count}"
            for name, count in sorted(tool_counts.items(), key=lambda entry: (-entry[1], entry[0]))[:5]
        )
    else:
        summary_tags = f"결과 {len(exec_group)}건"

    block_lines: list[str] = [
        f"<details><summary>⚙️ 실행 기록 ({len(exec_group)}건: {summary_tags})</summary>",
        "",
    ]
    for group_event in exec_group:
        icon = "▶" if group_event.role == "tool_call" else "↳"
        role_label = "CALL" if group_event.role == "tool_call" else "RESULT"
        block_lines.extend([
            f"#### {icon} `{role_label}` · `{group_event.tool_name}` (`{group_event.timestamp_iso}` · step `{group_event.step_index}`)",
            "",
            *wrap_markdown_code_block(group_event.content, "text"),
            "",
        ])
    block_lines.extend(["</details>", ""])
    return "\n".join(block_lines)


def _split_exec_group_blocks(exec_group: list[TrajectoryEvent], max_body_bytes: int) -> list[tuple[str, int]]:  # ---- 2
    """연속 도구 실행 그룹이 max_body_bytes를 넘으면 여러 <details> 블록으로 자동 분할한다 (EC-26)."""
    rendered_all = _render_exec_group_details(exec_group)
    rendered_bytes = len(rendered_all.encode())
    if rendered_bytes <= max_body_bytes or len(exec_group) == 1:
        return [(rendered_all, rendered_bytes)]

    split_blocks: list[tuple[str, int]] = []
    current_slice: list[TrajectoryEvent] = []
    for event in exec_group:
        candidate_slice = [*current_slice, event]
        candidate_md = _render_exec_group_details(candidate_slice)
        candidate_bytes = len(candidate_md.encode())
        if current_slice and candidate_bytes > max_body_bytes:
            previous_markdown = _render_exec_group_details(current_slice)
            split_blocks.append((previous_markdown, len(previous_markdown.encode())))
            current_slice = [event]
        else:
            current_slice = candidate_slice
    if current_slice:
        tail_md = _render_exec_group_details(current_slice)
        split_blocks.append((tail_md, len(tail_md.encode())))
    return split_blocks


def _append_segmented_text_blocks(
    blocks: list[tuple[str, int]],
    heading: str,
    content: str,
    text_budget: int,
    code_fenced: bool,
) -> None:
    """텍스트 본문을 text_budget 바이트 단위로 분할해 마크다운 블록 목록에 추가한다."""
    for segment_index, segment in enumerate(split_text_by_utf8_bytes(content, text_budget), start=1):
        continuation_suffix = f" (계속 {segment_index})" if segment_index > 1 else ""
        body_lines = wrap_markdown_code_block(segment, "text") if code_fenced else [segment]
        block_md = "\n".join([f"{heading}{continuation_suffix}", "", *body_lines, ""])
        blocks.append((block_md, len(block_md.encode())))


def _build_session_blocks(session_events: list[TrajectoryEvent], max_body_bytes: int) -> list[tuple[str, int]]:  # ---- 3
    """세션 이벤트 목록을 380KB 이하 마크다운 블록 시퀀스로 조립한다(모든 role에 대해 단조 종료 보장)."""
    blocks: list[tuple[str, int]] = []
    turn_no = 0
    index = 0
    event_count = len(session_events)
    text_budget = max(1024, max_body_bytes - 512)

    while index < event_count:
        event = session_events[index]
        if event.role == "user":
            turn_no += 1
            _append_segmented_text_blocks(
                blocks, f"## 👤 Turn {turn_no} · `{event.timestamp_iso}` — 사용자 입력", event.content, text_budget, True
            )
            index += 1
        elif event.role == "assistant":
            _append_segmented_text_blocks(
                blocks, f"### 🤖 에이전트 응답 · 생성 프롬프트 (`{event.timestamp_iso}`)", event.content, text_budget, False
            )
            index += 1
        elif event.role in {"tool_call", "tool_result"}:
            exec_group: list[TrajectoryEvent] = []
            while index < event_count and session_events[index].role in {"tool_call", "tool_result"}:
                exec_group.append(session_events[index])
                index += 1
            blocks.extend(_split_exec_group_blocks(exec_group, max_body_bytes))
        else:
            _append_segmented_text_blocks(
                blocks, f"### ℹ️ 기타 이벤트 (`{event.role}` · `{event.timestamp_iso}`)", event.content, text_budget, True
            )
            index += 1
    return blocks


def _allocate_unique_jsonl_name(session_id: str, safe_session_id: str, used_jsonl_names: set[str]) -> str:
    """세션 ID 정규화 충돌 시 6자리 해시로 고유 JSONL 파일명을 할당한다."""
    jsonl_name = f"{safe_session_id}.jsonl"
    if jsonl_name in used_jsonl_names:
        session_id_hash = hashlib.sha1(session_id.encode()).hexdigest()[:6]
        jsonl_name = f"{safe_session_id[:57]}_{session_id_hash}.jsonl"
    used_jsonl_names.add(jsonl_name)
    return jsonl_name


def _allocate_unique_session_stem(
    session_id: str,
    tool_slug: str,
    date_prefix: str,
    short_session_id: str,
    used_session_stems: set[tuple[str, str]],
) -> str:
    """동일 날짜·동일 앞 8자리 세션 ID 충돌 시 6자리 해시 접미사를 부여한다."""
    base_stem = f"{date_prefix}_{short_session_id}"
    if (tool_slug, base_stem) in used_session_stems:
        session_id_hash = hashlib.sha1(session_id.encode()).hexdigest()[:6]
        base_stem = f"{date_prefix}_{short_session_id}_{session_id_hash}"
    used_session_stems.add((tool_slug, base_stem))
    return base_stem


def _build_part_filenames(base_stem: str, total_parts: int) -> list[str]:
    """분할 파트 수에 따른 마크다운 파일명 리스트를 생성한다."""
    if total_parts == 1:
        return [f"{base_stem}.md"]
    return [f"{base_stem}-part{part_number}.md" for part_number in range(1, total_parts + 1)]


def _write_single_session_archive(
    sessions_root: Path,
    data_dir: Path,
    session_id: str,
    session_events: list[TrajectoryEvent],
    known_repos: set[str],
    writer_state: _TrajectoryWriterState,
) -> SessionArchiveMeta:
    """단일 세션의 JSONL 및 분할 마크다운 파트 파일을 기록하고 SessionArchiveMeta를 반환한다."""
    safe_session_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", session_id).strip("._")[:64] or "session"
    tool_name = session_events[0].tool
    tool_slug = "claude" if tool_name == "Claude Code" else "antigravity"
    project = session_events[0].project
    bucket = sanitize_bucket_path(resolve_repo_bucket(project, session_events[0].source_path, known_repos, home_dir=writer_state.home_dir))
    first_timestamp, last_timestamp = session_events[0].timestamp_iso, session_events[-1].timestamp_iso
    date_prefix = _safe_date_prefix(first_timestamp)
    short_session_id = safe_session_id[:8]

    jsonl_name = _allocate_unique_jsonl_name(session_id, safe_session_id, writer_state.used_jsonl_names)
    jsonl_path = data_dir / jsonl_name
    jsonl_body = "".join(json.dumps(asdict(event), ensure_ascii=False) + "\n" for event in session_events)
    write_text_atomic_if_changed(jsonl_path, jsonl_body)
    writer_state.keep_trajectory_files.add(jsonl_path)
    jsonl_size = jsonl_path.stat().st_size

    blocks = _build_session_blocks(session_events, writer_state.max_body_bytes)
    chunks = pack_sized_blocks(blocks, writer_state.max_body_bytes)
    tool_out_dir = ensure_safe_dir_under_root(sessions_root / tool_slug, sessions_root, unlink_symlink=True)
    base_stem = _allocate_unique_session_stem(session_id, tool_slug, date_prefix, short_session_id, writer_state.used_session_stems)
    filenames = _build_part_filenames(base_stem, len(chunks))

    role_counts = _count_session_roles(session_events)
    part_header = _SessionPartHeader(
        session_id=session_id, short_id=short_session_id, tool_name=tool_name, bucket=bucket, project=project,
        first_timestamp=first_timestamp, last_timestamp=last_timestamp, jsonl_name=jsonl_name,
        jsonl_size=jsonl_size, role_counts=role_counts,
    )
    md_total_bytes = _write_session_markdown_parts(tool_out_dir, filenames, chunks, writer_state.keep_trajectory_files, part_header)
    return SessionArchiveMeta(
        session_id=session_id, short_id=short_session_id, tool=tool_name, tool_slug=tool_slug, project=project,
        bucket=bucket, first_timestamp=first_timestamp, last_timestamp=last_timestamp, role_counts=role_counts,
        total_events=len(session_events), parts=len(chunks),
        first_markdown_rel_path=f"./sessions/{tool_slug}/{filenames[0]}", jsonl_rel_path=f"./data/{jsonl_name}",
        jsonl_size=jsonl_size, markdown_size=md_total_bytes,
    )


def _write_session_markdown_parts(
    tool_out_dir: Path,
    filenames: list[str],
    chunks: list[list[str]],
    keep_trajectory_files: set[Path],
    part_header: _SessionPartHeader,
) -> int:
    """단일 세션의 분할 마크다운 파트 파일들을 원자적으로 기록하고 총 바이트 크기를 반환한다."""
    counts = part_header.role_counts
    total_parts = len(chunks)
    md_total_bytes = 0
    for part_number, chunk in enumerate(chunks, start=1):
        out_path = tool_out_dir / filenames[part_number - 1]
        nav_bar = build_part_navigation_bar("[← 전체 실행 궤적 목차](../../README.md)", filenames, part_number)
        part_suffix = f" (Part {part_number}/{total_parts})" if total_parts > 1 else ""
        lines: list[str] = [
            f"# 🔎 {part_header.tool_name} 세션 실행 궤적 — `{part_header.short_id}`{part_suffix}", "", nav_bar, "",
            f"- **세션 ID**: `{part_header.session_id}` | **도구**: `{part_header.tool_name}` | **저장소 버킷**: `{part_header.bucket}` (`{part_header.project}`)",
            f"- **기간**: `{part_header.first_timestamp}` ~ `{part_header.last_timestamp}`",
            f"- **구성**: 사용자 입력 **{counts.user:,}건** · 에이전트 응답/생성 프롬프트 **{counts.assistant:,}건** · 도구 호출 **{counts.tool_call:,}회** · 실행 결과 **{counts.tool_result:,}건**",
            f"- **정형 Raw JSONL**: [`data/{part_header.jsonl_name}`](../../data/{part_header.jsonl_name}) ({format_size(part_header.jsonl_size)})",
            "", "---", "",
        ]
        lines.extend(chunk)
        lines.extend(["---", "", nav_bar, ""])
        write_text_atomic_if_changed(out_path, "\n".join(lines))
        keep_trajectory_files.add(out_path)
        md_total_bytes += out_path.stat().st_size
    return md_total_bytes


def _render_trajectories_readme(now_str: str, session_metas: list[SessionArchiveMeta]) -> str:
    """trajectories/README.md 마스터 색인 문서를 렌더링한다."""
    total_events = sum(meta.total_events for meta in session_metas)
    total_assistant_events = sum(meta.role_counts.assistant for meta in session_metas)
    total_calls = sum(meta.role_counts.tool_call for meta in session_metas)
    antigravity_session_count = sum(1 for meta in session_metas if meta.tool_slug == "antigravity")
    claude_session_count = sum(1 for meta in session_metas if meta.tool_slug == "claude")

    readme_lines: list[str] = [
        "# 🔎 L4 AI 세션 실행 궤적 아카이브 (`trajectories/`)", "",
        "Antigravity 및 Claude Code 주 세션의 **사용자 입력 · 에이전트가 출력한 프롬프트/응답 전문 · 도구 호출 및 실행 결과**를",
        "시간순으로 영구 보존(Append-only)하고 공개 안전 정화(Redaction)하여 제공하는 `L4 · Execution Trace` 아카이브입니다.", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **총 보존 세션 수**: **{len(session_metas):,}개** (Antigravity: `{antigravity_session_count}개` / Claude Code: `{claude_session_count}개`)",
        f"- **총 기록 스텝**: **{total_events:,}건** (에이전트 응답·생성 프롬프트 `{total_assistant_events:,}건` / 도구 호출 `{total_calls:,}회`)",
        "- **상위 아카이브**: [`central-docs` 루트](../README.md) · [`PROMPT_HIERARCHY.md`](../PROMPT_HIERARCHY.md) · [`prompts/README.md`](../prompts/README.md)",
        "", "---", "", "## 📋 전체 세션 목록 (최신 활동순)", "",
        "| 최근 시각 | 도구 | 저장소 버킷 | 세션 ID | 사용자 | 응답·프롬프트 | 도구 호출 | 대본 (400KB 분할) | JSONL |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
    ]
    if not session_metas:
        readme_lines.append("| `-` | `-` | `-` | _수집된 세션 궤적 없음_ | 0 | 0 | 0 | `-` | `-` |")
    else:
        for session_meta in session_metas:
            part_label = f"Part 1/{session_meta.parts}" if session_meta.parts > 1 else "단일"
            counts = session_meta.role_counts
            readme_lines.append(
                f"| `{session_meta.last_timestamp[:16]}` | `{session_meta.tool}` | `{escape_md_table(session_meta.bucket)}` | "
                f"`{session_meta.short_id}` | {counts.user:,} | **{counts.assistant:,}** | "
                f"{counts.tool_call:,} | [열기 ({part_label})]({session_meta.first_markdown_rel_path}) | "
                f"[JSONL]({session_meta.jsonl_rel_path}) ({format_size(session_meta.jsonl_size)}) |"
            )

    readme_lines.extend([
        "", "---", "", "## 🛡️ 보존 · 경량화 · 공개 정화 원칙", "",
        "- **응답·생성 프롬프트 전문 무손실**: 사용자 입력(`user`)과 에이전트 출력(`assistant`, 생성 프롬프트·판정·리포트 포함)은 절단 없이 전문 보존합니다.",
        "- **도구 실행 경량화 + 무결성 지문**: 실행 명령(`run_command`/`Bash`)과 검증 결과는 앞뒤 핵심 구간 + 원본 SHA-256 지문으로 보존하고, 단순 대용량 파일 읽기(`read_file` 등)는 크기·줄 수·해시 1줄 요약으로 압축해 Git 비대화를 방지합니다.",
        "- **Append-only + 공개 정화**: 원본 로그가 삭제돼도 직전 `trajectories/data/*.jsonl`을 승계하며, 모든 본문은 시크릿·PII·로컬 계정명 정화 필터를 거칩니다.",
        '- **통합 검색**: `central-docs -f "<검색어>"` 실행 시 파일명·사용자 프롬프트뿐 아니라 에이전트 응답·생성 프롬프트·실행 명령까지 동시에 검색됩니다.',
        "",
    ])
    return "\n".join(readme_lines)


def write_session_trajectory_archives(
    target_dir: Path,
    sessions: dict[str, list[TrajectoryEvent]],
    known_repos: set[str],
    max_md_bytes: int = SHOWCASE_MAX_MD_BYTES,
    runtime_context: RuntimeContext | None = None,
) -> tuple[Path, dict[str, list[SessionArchiveMeta]]]:
    """trajectories/ 분할 MD·JSONL·README를 생성하고 저장소별 SessionArchiveMeta 맵을 반환한다."""
    effective_context = runtime_context or RuntimeContext()
    trajectories_dir = ensure_safe_dir_under_root(target_dir / "trajectories", target_dir, unlink_symlink=True)
    data_dir = ensure_safe_dir_under_root(trajectories_dir / "data", target_dir, unlink_symlink=True)
    sessions_root = ensure_safe_dir_under_root(trajectories_dir / "sessions", target_dir, unlink_symlink=True)

    writer_state = _TrajectoryWriterState(
        max_body_bytes=max(4096, max_md_bytes - 2400),
        keep_trajectory_files=set(),
        used_jsonl_names=set(),
        used_session_stems=set(),
        home_dir=effective_context.home_dir,
    )
    session_metas: list[SessionArchiveMeta] = []
    sessions_by_repo: dict[str, list[SessionArchiveMeta]] = {}

    sorted_sessions = sorted(
        sessions.items(),
        key=lambda entry: (entry[1][-1].sort_ts if entry[1] else 0.0, entry[0]),
        reverse=True,
    )
    with scoped_write_security(target_root=target_dir):
        for session_id, session_events in sorted_sessions:
            if not session_events:
                continue
            meta = _write_single_session_archive(sessions_root, data_dir, session_id, session_events, known_repos, writer_state)
            session_metas.append(meta)
            sessions_by_repo.setdefault(meta.bucket, []).append(meta)

        readme_path = trajectories_dir / "README.md"
        write_text_atomic_if_changed(readme_path, _render_trajectories_readme(effective_context.current_local_timestamp(), session_metas), ignore_timestamp_line=True)
        writer_state.keep_trajectory_files.add(readme_path)
    prune_stale_tree(trajectories_dir, writer_state.keep_trajectory_files)
    return readme_path, sessions_by_repo


# ======== 노트 ========
# 1 세션 날짜 접두사 Path Traversal 방어
#   설명: 기존 first_ts[:10] 검사는 "2026-12/.." 같은 경로 탈출 문자열을 허용했다(EC-04).
#     엄격한 ISO_DATE_RE(^\d{4}-\d{2}-\d{2}$) 검증 후 불일치 시 'unknown'으로 폴백한다.
#   관련: CWE-22, Code Complete 2 Ch.8
#   개념: Path Traversal 방어, 정규식 화이트리스트
# 2 초대형 도구 실행 그룹 다중 분할
#   설명: 연속 수백 회 tool_call/tool_result exec_group이 380KB를 넘을 때 단일 초대형 파일이 되지 않도록
#     스텝 단위로 <details> 그룹을 분할해 GitHub 렌더링 한계를 준수한다(EC-26).
#   관련: Code Complete 2 Ch.8
#   개념: 청크 분할, 출력 크기 상한 불변식
# 3 비표준 TrajectoryEvent.role 무한 루프 차단 및 단조 종료 보장
#   설명: 기존 else 분기는 role이 user/assistant/tool_call/tool_result 외('thought', 'system' 등)일 때
#     내부 while이 0회 실행되어 index가 증가하지 않는 무한 루프·OOM DoS가 발생했다.
#     tool_call/tool_result를 명시 elif로 분리하고 else 폴백에서 무조건 index += 1을 보장한다.
#   관련: ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1, 레거시코드활용전략, Code Complete 2 Ch.8
#   개념: 루프 종료 불변식(Loop Variant), 방어적 경계 분할
