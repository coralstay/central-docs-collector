# ---
# title: collector/writers/prompts_showcase.py
# description: GitHub 웹 380KB 이하 월·파트 분할 프롬프트 공개 쇼케이스(prompts/) 및 4종 JSONL 라이터 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 prompts_showcase.py는 5-튜플·4-튜플·3-튜플 익명 파라미터와 비타입 10-키 딕셔너리,
#   중복 도구 필터링, CC=14 복잡도를 포함했다. PromptToolBuckets·ShowcasePageMeta·_ShowcaseRenderBundle
#   명명 Value Object로 전환해 Connascence of Position/Meaning과 중복을 제거한다.
#   참고 도서: 리팩터링 2판 Ch.3·6 (Introduce Parameter Object·Extract Module), Code Complete 2 Ch.8·11,
#   소프트웨어 아키텍처 The Hard Parts (Connascence 축소), 읽기 쉬운 코드 Ch.2-3.
#   참고 표준: CWE-22 (Path Traversal), RFC 3629 (UTF-8 경계 절단), ISO/IEC 25010:2023.
# [동작] prompts/data/*.jsonl 4종, prompts/{claude,antigravity,other}/*.md 분할 파일, prompts/README.md를
#   원자적으로 생성하고 비활성 잔여 파일을 정리한다.
# [확인] test_central_docs_collector.py, test_behavioral_quality.py (EC-04·EC-26·MR-4)로 검증한다.
# [한계] 입력 PromptRecord는 호출자에서 정화 완료된 상태임을 전제로 직렬화한다.
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from collector.config import SHOWCASE_MAX_MD_BYTES, YEAR_MONTH_RE
from collector.filesystem import prune_stale_tree, write_text_atomic_if_changed
from collector.markdown import (
    build_part_navigation_bar,
    pack_sized_blocks,
    split_text_by_utf8_bytes,
    wrap_markdown_code_block,
)
from collector.models import PromptRecord, PromptToolBuckets, ShowcasePageMeta
from collector.path_security import ensure_safe_dir_under_root, scoped_write_security
from collector.runtime import RuntimeContext
from collector.text_utils import format_size


@dataclass(frozen=True)
class _ChunkPageContext:
    """단일 분할 마크다운 페이지 생성에 필요한 불변 메타데이터 Parameter Object."""

    tool_dir: Path
    tool_slug: str
    tool_title: str
    year_month: str
    month_total_count: int
    data_file: str


@dataclass(frozen=True)
class _ShowcaseJsonlSizes:
    """prompts/data/*.jsonl 4종 파일의 바이트 크기 묶음 Value Object."""

    claude_and_antigravity_bytes: int
    claude_bytes: int
    antigravity_bytes: int
    all_tools_bytes: int


@dataclass(frozen=True)
class _ShowcaseRenderBundle:
    """prompts/README.md 렌더링용 명명 Parameter Object (3개 익명 튜플 대체)."""

    buckets: PromptToolBuckets
    jsonl_sizes: _ShowcaseJsonlSizes
    claude_pages: list[ShowcasePageMeta]
    antigravity_pages: list[ShowcasePageMeta]
    other_pages: list[ShowcasePageMeta]


def write_jsonl_records(path: Path, records: list[PromptRecord]) -> int:
    """정규화된 PromptRecord 리스트를 UTF-8 JSONL 파일로 기록하고 바이트 크기를 반환한다."""
    body = "".join(json.dumps(asdict(record), ensure_ascii=False) + "\n" for record in records)
    write_text_atomic_if_changed(path, body)
    return path.stat().st_size


def _safe_year_month(timestamp_iso: str) -> str:  # ---- 1
    """timestamp_iso 앞 7자리가 엄격한 YYYY-MM 형식일 때만 채택하고 아니면 'unknown'으로 폴백한다 (EC-04)."""
    candidate = timestamp_iso[:7]
    return candidate if YEAR_MONTH_RE.match(candidate) else "unknown"


def _build_prompt_markdown_blocks(
    month_records: list[PromptRecord],
    max_body_bytes: int,
) -> list[tuple[tuple[PromptRecord, str], int]]:
    """단일 프롬프트가 max_body_bytes를 초과하면 UTF-8 경계 연속 블록으로 안전 분할한다 (EC-26)."""
    blocks: list[tuple[tuple[PromptRecord, str], int]] = []
    safe_text_budget = max(1024, max_body_bytes - 512)
    for item_index, prompt_record in enumerate(month_records, start=1):
        text_segments = split_text_by_utf8_bytes(prompt_record.prompt_text, safe_text_budget)
        total_segments = len(text_segments)
        for segment_index, segment_text in enumerate(text_segments, start=1):
            continuation_suffix = f" (계속 {segment_index}/{total_segments})" if total_segments > 1 else ""
            block_lines = [
                f"### #{item_index} · `{prompt_record.timestamp_iso}` · `{prompt_record.project}`{continuation_suffix}", "",
                f"- **도구**: `{prompt_record.tool}` | **채널**: `{prompt_record.channel}` | **세션**: `{prompt_record.session_id[:16]}`",
                "", *wrap_markdown_code_block(segment_text, "text"), "",
            ]
            block_markdown = "\n".join(block_lines)
            blocks.append(((prompt_record, block_markdown), len(block_markdown.encode())))
    return blocks


def _write_single_prompt_chunk_page(
    page_context: _ChunkPageContext,
    filenames: list[str],
    part_number: int,
    chunk: list[tuple[PromptRecord, str]],
) -> ShowcasePageMeta:
    """분할된 단일 월·파트 프롬프트 마크다운 파일을 기록하고 ShowcasePageMeta를 반환한다."""
    filename = filenames[part_number - 1]
    out_path = page_context.tool_dir / filename
    first_timestamp = chunk[0][0].timestamp_iso
    last_timestamp = chunk[-1][0].timestamp_iso
    total_parts = len(filenames)
    nav_bar = build_part_navigation_bar("[← 프롬프트 쇼케이스 목차](../README.md)", filenames, part_number)
    part_label = f" (Part {part_number}/{total_parts})" if total_parts > 1 else ""
    lines: list[str] = [
        f"# {page_context.tool_title} 프롬프트 — `{page_context.year_month}`{part_label}", "", nav_bar, "",
        f"- **수록 건수**: **{len(chunk):,}건** (해당 월 전체 `{page_context.month_total_count:,}건`)",
        f"- **기간**: `{first_timestamp}` ~ `{last_timestamp}`",
        f"- **정형 Raw 데이터셋**: [`{page_context.data_file}`](../data/{page_context.data_file})", "", "---", "",
    ]
    for _, block_markdown in chunk:
        lines.append(block_markdown)
    lines.extend(["---", "", nav_bar, ""])
    write_text_atomic_if_changed(out_path, "\n".join(lines))
    return ShowcasePageMeta(
        tool=page_context.tool_title, tool_slug=page_context.tool_slug, year_month=page_context.year_month,
        part=part_number, total_parts=total_parts, rel_path=f"./{page_context.tool_slug}/{filename}",
        count=len(chunk), first_timestamp=first_timestamp, last_timestamp=last_timestamp,
        size_bytes=out_path.stat().st_size,
    )


def write_chunked_tool_months(
    tool_dir: Path,
    tool_slug: str,
    tool_title: str,
    records: list[PromptRecord],
    max_md_bytes: int = SHOWCASE_MAX_MD_BYTES,
    jsonl_name: str | None = None,
) -> list[ShowcasePageMeta]:
    """도구별 프롬프트를 연-월별 380KB 이하 마크다운 파트 파일로 분할 기록한다."""
    tool_dir.mkdir(parents=True, exist_ok=True)
    by_month: dict[str, list[PromptRecord]] = {}
    for prompt_record in records:
        by_month.setdefault(_safe_year_month(prompt_record.timestamp_iso), []).append(prompt_record)

    max_body_bytes = max(4096, max_md_bytes - 2048)
    written_pages: list[ShowcasePageMeta] = []
    data_file = jsonl_name or f"{tool_slug}.jsonl"

    for year_month in sorted(by_month.keys()):
        month_records = by_month[year_month]
        chunks = pack_sized_blocks(_build_prompt_markdown_blocks(month_records, max_body_bytes), max_body_bytes)
        total_parts = len(chunks)
        filenames = [
            f"{year_month}.md" if total_parts == 1 else f"{year_month}-part{part_number}.md"
            for part_number in range(1, total_parts + 1)
        ]
        page_context = _ChunkPageContext(tool_dir, tool_slug, tool_title, year_month, len(month_records), data_file)
        for part_number, chunk in enumerate(chunks, start=1):
            written_pages.append(_write_single_prompt_chunk_page(page_context, filenames, part_number, chunk))
    return written_pages


def _append_showcase_tool_table(readme_lines: list[str], pages: list[ShowcasePageMeta], empty_label: str) -> None:
    """prompts/README.md의 도구별 월별 분할 파일 표 행을 추가한다."""
    if not pages:
        readme_lines.append(f"| `-` | `-` | _수록된 {empty_label} 프롬프트 없음_ | 0건 | `-` | 0 B |")
        return
    for page_meta in pages:
        part_label = f"{page_meta.part}/{page_meta.total_parts}" if page_meta.total_parts > 1 else "단일"
        readme_lines.append(
            f"| `{page_meta.year_month}` | {part_label} | [`{page_meta.rel_path}`]({page_meta.rel_path}) | "
            f"**{page_meta.count:,}건** | `{page_meta.first_timestamp[:10]}` ~ `{page_meta.last_timestamp[:10]}` | "
            f"{format_size(page_meta.size_bytes)} |"
        )


def _render_prompts_showcase_readme(now_str: str, bundle: _ShowcaseRenderBundle) -> str:
    """prompts/README.md 전체 본문을 렌더링한다."""
    buckets = bundle.buckets
    sizes = bundle.jsonl_sizes
    claude_and_antigravity_records = buckets.claude_and_antigravity
    date_span = (
        f"`{claude_and_antigravity_records[0].timestamp_iso}` ~ `{claude_and_antigravity_records[-1].timestamp_iso}`"
        if claude_and_antigravity_records
        else "`-`"
    )

    readme_lines: list[str] = [
        "# 💬 Claude Code · Antigravity 전체 사용자 프롬프트 공개 아카이브", "",
        "지금까지 작업하며 직접 작성한 **Claude Code**와 **Antigravity**의 모든 사용자 프롬프트를 전수 수집·중복 제거·민감정보 정화(Redaction)하여 공개하는 아카이브입니다.",
        "GitHub 웹 브라우저에서 깨짐 없이 바로 읽을 수 있도록 **모든 마크다운 파일을 400 KB 이하 월·파트별로 자동 분할**하고, 기계 분석용 **정형 JSONL 데이터셋**을 함께 제공합니다.", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **Claude Code + Antigravity 총합**: **{len(claude_and_antigravity_records):,}건** (기간: {date_span})",
        f"  - **Claude Code**: **{len(buckets.claude):,}건** (`{len(bundle.claude_pages)}`개 마크다운 파일)",
        f"  - **Antigravity**: **{len(buckets.antigravity):,}건** (`{len(bundle.antigravity_pages)}`개 마크다운 파일)",
        f"- **보조 도구 (Codex · Cursor 포함 전체)**: **{len(buckets.all_records):,}건** (보조 `{len(buckets.other):,}건`)",
        "- **상위 아카이브**: [`central-docs` 루트](../README.md) · [`PROMPT_HIERARCHY.md`](../PROMPT_HIERARCHY.md) · [`COVERAGE_AUDIT.md`](../COVERAGE_AUDIT.md)",
        "", "---", "", "## 📦 1. 정형 Raw 데이터셋 (JSONL — 기계 분석 · RAG · 평가용)", "",
        "| 파일 | 범위 | 건수 | 크기 |", "| :--- | :--- | ---: | ---: |",
        f"| [`data/claude-and-antigravity.jsonl`](./data/claude-and-antigravity.jsonl) | **Claude Code + Antigravity 통합** | **{len(claude_and_antigravity_records):,}건** | {format_size(sizes.claude_and_antigravity_bytes)} |",
        f"| [`data/claude.jsonl`](./data/claude.jsonl) | Claude Code 전용 | **{len(buckets.claude):,}건** | {format_size(sizes.claude_bytes)} |",
        f"| [`data/antigravity.jsonl`](./data/antigravity.jsonl) | Antigravity 전용 | **{len(buckets.antigravity):,}건** | {format_size(sizes.antigravity_bytes)} |",
        f"| [`data/all-tools.jsonl`](./data/all-tools.jsonl) | 전체 4개 도구 통합 (Codex · Cursor 포함) | **{len(buckets.all_records):,}건** | {format_size(sizes.all_tools_bytes)} |",
        "", "**JSONL 1줄 스키마 (고정 8개 키)**:",
        "`timestamp_iso` · `sort_ts` · `tool` · `channel` · `project` · `session_id` · `source_path` · `prompt_text`",
        "", "---", "", "## 🤖 2. Claude Code 월별 프롬프트 (GitHub 웹 즉시 열람)", "",
        "| 연-월 | 파트 | 파일 | 건수 | 기간 | 크기 |", "| :--- | :---: | :--- | ---: | :--- | ---: |",
    ]
    _append_showcase_tool_table(readme_lines, bundle.claude_pages, "Claude Code")
    readme_lines.extend([
        "", "---", "", "## 🚀 3. Antigravity 월별 프롬프트 (GitHub 웹 즉시 열람)", "",
        "| 연-월 | 파트 | 파일 | 건수 | 기간 | 크기 |", "| :--- | :---: | :--- | ---: | :--- | ---: |",
    ])
    _append_showcase_tool_table(readme_lines, bundle.antigravity_pages, "Antigravity")
    if bundle.other_pages:
        readme_lines.extend(["", "---", "", "## 🧭 4. 보조 도구 (Codex · Cursor)", "", "| 연-월 | 파일 | 건수 | 크기 |", "| :--- | :--- | ---: | ---: |"])
        for page_meta in bundle.other_pages:
            readme_lines.append(f"| `{page_meta.year_month}` | [`{page_meta.rel_path}`]({page_meta.rel_path}) | **{page_meta.count:,}건** | {format_size(page_meta.size_bytes)} |")
    readme_lines.extend([
        "", "---", "", "## 🛡️ 수집 · 중복 제거 · 공개 정화 원칙", "",
        "- **전문 우선 + Append-only 보존**: `history.jsonl` 축약본보다 원본 세션 트랜스크립트를 우선 스캔하고, 직전 JSONL Record를 승계 병합해 30일 TTL 삭제분도 영구 보존합니다.",
        "- **서브에이전트·시스템 노이즈 배제**: 서브에이전트 위임 로그(`subagents/agent-*.jsonl`), 중단 마커, 단순 제어어(`clear`/`exit` 등)는 제외하고 사람이 직접 입력한 프롬프트만 추출합니다.",
        "- **공개 안전 정화(Redaction)**: 로컬 원본 파일은 일절 수정하지 않으며, 공개 저장소 기록 시 개인키·API 시크릿·JWT·이메일·전화번호·사설 IP·로컬 계정명·제3자 실명을 자동 마스킹합니다.",
        "- **수동 갱신 명령**: `central-docs --git-snapshot --git-push`", "",
    ])
    return "\n".join(readme_lines)


def write_public_prompts_showcase(
    target_dir: Path,
    records: list[PromptRecord],
    max_md_bytes: int = SHOWCASE_MAX_MD_BYTES,
    runtime_context: RuntimeContext | None = None,
) -> Path:
    """GitHub 웹 즉시 열람용 prompts/ 공개 쇼케이스(분할 MD + 4종 JSONL + README)를 생성한다."""
    effective_context = runtime_context or RuntimeContext()
    prompts_dir = ensure_safe_dir_under_root(target_dir / "prompts", target_dir, unlink_symlink=True)
    data_dir = ensure_safe_dir_under_root(prompts_dir / "data", target_dir, unlink_symlink=True)
    for tool_subdir in ("claude", "antigravity", "other"):
        ensure_safe_dir_under_root(prompts_dir / tool_subdir, target_dir, unlink_symlink=True)

    with scoped_write_security(target_root=target_dir):
        buckets = PromptToolBuckets.from_records(records)
        jsonl_sizes = _ShowcaseJsonlSizes(
            claude_and_antigravity_bytes=write_jsonl_records(data_dir / "claude-and-antigravity.jsonl", buckets.claude_and_antigravity),
            claude_bytes=write_jsonl_records(data_dir / "claude.jsonl", buckets.claude),
            antigravity_bytes=write_jsonl_records(data_dir / "antigravity.jsonl", buckets.antigravity),
            all_tools_bytes=write_jsonl_records(data_dir / "all-tools.jsonl", buckets.all_records),
        )
        claude_pages = write_chunked_tool_months(prompts_dir / "claude", "claude", "Claude Code", buckets.claude, max_md_bytes=max_md_bytes)
        antigravity_pages = write_chunked_tool_months(prompts_dir / "antigravity", "antigravity", "Antigravity", buckets.antigravity, max_md_bytes=max_md_bytes)
        other_pages = (
            write_chunked_tool_months(prompts_dir / "other", "other", "Codex · Cursor", buckets.other, max_md_bytes=max_md_bytes, jsonl_name="all-tools.jsonl")
            if buckets.other else []
        )

        readme_path = prompts_dir / "README.md"
        render_bundle = _ShowcaseRenderBundle(buckets, jsonl_sizes, claude_pages, antigravity_pages, other_pages)
        write_text_atomic_if_changed(readme_path, _render_prompts_showcase_readme(effective_context.current_local_timestamp(), render_bundle), ignore_timestamp_line=True)

    keep_prompt_files: set[Path] = {
        readme_path, data_dir / "claude-and-antigravity.jsonl", data_dir / "claude.jsonl",
        data_dir / "antigravity.jsonl", data_dir / "all-tools.jsonl",
    }
    for page_meta in claude_pages + antigravity_pages + other_pages:
        keep_prompt_files.add(prompts_dir / page_meta.rel_path.lstrip("./"))
    prune_stale_tree(prompts_dir, keep_prompt_files)
    return readme_path


# ======== 노트 ========
# 1 연-월 경로 결합 Path Traversal 방어
#   설명: 기존 timestamp_iso[:7] 조건(len>=7 and [4]=="-")은 "../../-a" 같은 문자열을 통과시켰다(EC-04).
#     엄격한 정규식(^\d{4}-\d{2}$) 검증 후 불일치 시 'unknown'으로 폴백한다.
#   관련: CWE-22, Code Complete 2 Ch.8
#   개념: Path Traversal 방어, 안전 기본값
