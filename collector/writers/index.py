# ---
# title: collector/writers/index.py
# description: 6대 관점 마스터 인덱스(INDEX.md)·공개 README.md·LICENSE 동기화 라이터 (O(N) 1-pass 집계) (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 index.py의 중첩 5-튜플 파라미터(totals)를 명명 Value Object(_IndexSummaryCounts + TrajectoryStats)로
#   대체해 Connascence of Position을 제거하고, LICENSE_PATH를 L2 env_paths.py에서 참조한다.
#   참고 도서: Code Complete 2 Ch.25 (성능 전략), 데이터 중심 어플리케이션 설계 Ch.1,
#   리팩터링 2판 Ch.6 (Introduce Parameter Object·Extract Function), 소프트웨어 아키텍처 The Hard Parts.
# [동작] defaultdict 기반 O(N) 1-pass 버킷 집계로 INDEX.md와 README.md를 생성하고,
#   collector.env_paths.LICENSE_PATH에서 LICENSE 파일을 원자 복사한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_advanced_quality.py로 검증한다.
# [한계] 마스터 인덱스 렌더링과 LICENSE 배치만 수행하며 개별 아카이브 생성은 타 라이터가 담당한다.
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from collector.config import CATEGORY_META
from collector.env_paths import LICENSE_PATH
from collector.filesystem import (
    copy_file_atomic_if_changed,
    write_text_atomic_if_changed,
)
from collector.markdown import escape_md_table, to_masked_file_uri
from collector.models import CollectedItem, TrajectoryStats
from collector.path_security import scoped_write_security
from collector.redaction import mask_home_username
from collector.runtime import RuntimeContext
from collector.text_utils import format_size


@dataclass(frozen=True)
class _IndexSummaryCounts:
    """INDEX.md 및 루트 README.md 렌더링용 집계 Value Object (중첩 5-튜플 대체)."""

    total_count: int
    markdown_count: int
    non_markdown_count: int
    prompt_count: int
    trajectory_stats: TrajectoryStats


def _group_items_single_pass(  # ---- 1
    items: list[CollectedItem],
) -> tuple[dict[str, list[CollectedItem]], dict[str, list[CollectedItem]], int]:
    """전체 수집 항목을 1-pass O(N)으로 카테고리별·프로젝트별 버킷으로 집계한다 (EC-24)."""
    items_by_category: dict[str, list[CollectedItem]] = defaultdict(list)
    items_by_project: dict[str, list[CollectedItem]] = defaultdict(list)
    md_total = 0
    for collected_item in items:
        items_by_category[collected_item.category].append(collected_item)
        items_by_project[collected_item.project].append(collected_item)
        if collected_item.extension == ".md":
            md_total += 1
    return items_by_category, items_by_project, md_total


def _render_index_header_lines(
    target_dir: Path,
    workspace_root: Path,
    summary_counts: _IndexSummaryCounts,
    include_global: bool,
    now_str: str,
    home_dir: Path,
) -> list[str]:
    """INDEX.md 상단 요약 및 바로가기 링크 섹션을 생성한다."""
    trajectory_stats = summary_counts.trajectory_stats
    global_desc = "`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`" if include_global else "제외됨 (`--no-global`)"
    lines: list[str] = [
        "# 🗂️ 소프트웨어 엔지니어링 & AI 에이전트 중앙 지식/결정/프롬프트 저장소", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **스캔 워크스페이스**: `{mask_home_username(str(workspace_root), home_dir=home_dir)}`",
        f"- **글로벌 스캔 경로**: {global_desc}",
        f"- **중앙 수집 폴더**: `{mask_home_username(str(target_dir), home_dir=home_dir)}`",
        f"- **총 수집 파일 수**: **{summary_counts.total_count:,}개** (마크다운 `{summary_counts.markdown_count:,}개` / 비-MD 설정·스크립트·로그 `{summary_counts.non_markdown_count:,}개`)",
        f"- **전수 추출된 고유 프롬프트**: **{summary_counts.prompt_count:,}건**", "",
        "## 🧭 프롬프트 계층 · 저장소별 결정사항 · 완전성 감사 바로가기", "",
        f"- 🏛️ **[프롬프트 · 컨텍스트 5계층 디렉터리 (`prompt-hierarchy/`)]({to_masked_file_uri(target_dir / 'prompt-hierarchy', home_dir=home_dir)})** · [요약 인덱스 (`PROMPT_HIERARCHY.md`)]({to_masked_file_uri(target_dir / 'PROMPT_HIERARCHY.md', home_dir=home_dir)})",
        f"- 📚 **[Chip Huyen & 논문 레퍼런스 디렉터리 (`references/`)]({to_masked_file_uri(target_dir / 'references', home_dir=home_dir)})**",
        f"- 📑 **[저장소별 결정사항 통합 인덱스 (`DECISIONS_INDEX.md`)]({to_masked_file_uri(target_dir / 'DECISIONS_INDEX.md', home_dir=home_dir)})**",
        f"- 🛡️ **[완전성 검증 & 누락 감사 리포트 (`COVERAGE_AUDIT.md`)]({to_masked_file_uri(target_dir / 'COVERAGE_AUDIT.md', home_dir=home_dir)})**",
        f"- 📂 **[저장소별 L0~L4 분류 폴더 (`by-repo/`)]({to_masked_file_uri(target_dir / 'by-repo', home_dir=home_dir)})** — `00-L0-system-policy` ~ `04-L4-execution-trace` (프롬프트·Git 커밋 포함)", "",
    ]
    if include_global:
        lines.extend([
            "## ⚡ 프롬프트 · L4 세션 실행 궤적 통합 아카이브 바로가기", "",
            f"- 🔎 **[L4 AI 세션 실행 궤적 아카이브 (`trajectories/README.md`)]({to_masked_file_uri(target_dir / 'trajectories' / 'README.md', home_dir=home_dir)})** — **{trajectory_stats.session_count:,}개** 주 세션 (`{trajectory_stats.event_count:,}` 스텝: 사용자 입력 + 에이전트 응답·생성 프롬프트 전문 + 도구 실행 기록)",
            f"- 💬 **[Claude · Antigravity 공개 프롬프트 쇼케이스 (`prompts/README.md`)]({to_masked_file_uri(target_dir / 'prompts' / 'README.md', home_dir=home_dir)})** — 400 KB 이하 월·파트별 분할 마크다운 + 정화 Raw JSONL",
            f"- 🕒 **[전체 AI 프롬프트 시계열 통합본 열기]({to_masked_file_uri(target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md', home_dir=home_dir)})**",
            f"- 🤖 **[Claude Code 프로젝트별 프롬프트 모음 열기]({to_masked_file_uri(target_dir / 'prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md', home_dir=home_dir)})**",
            f"- 🚀 **[Antigravity & Gemini 세션별 프롬프트 모음 열기]({to_masked_file_uri(target_dir / 'prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md', home_dir=home_dir)})**",
            f"- 🧭 **[Codex & Cursor 프롬프트 모음 열기]({to_masked_file_uri(target_dir / 'prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md', home_dir=home_dir)})**",
            f"- 🧠 **[Codex 메모리·목표 아카이브 열기]({to_masked_file_uri(target_dir / 'decision__EXTRACTED__CODEX_MEMORIES_GOALS.md', home_dir=home_dir)})**",
            f"- 🧾 **[프롬프트 정규화 데이터셋 (JSONL)]({to_masked_file_uri(target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl', home_dir=home_dir)})**", "",
        ])
    return lines


def _append_index_tables(
    lines: list[str],
    target_dir: Path,
    items_by_category: dict[str, list[CollectedItem]],
    items_by_project: dict[str, list[CollectedItem]],
    home_dir: Path,
) -> None:
    """INDEX.md의 관점별 요약·프로젝트별 분포·상세 파일 테이블을 추가한다."""
    lines.extend(["## 📊 1. 관점별(Category) 수집 요약", "", "| 관점 코드 | 관점 명칭 | 설명 | 파일 수 |", "| :--- | :--- | :--- | ---: |"])
    for category_key, (category_title, category_description) in CATEGORY_META.items():
        lines.append(
            f"| `{category_key}` | [{category_title}](#cat-{category_key}) | {category_description} | "
            f"**{len(items_by_category[category_key])}개** |"
        )

    lines.extend([
        "", "## 📦 2. 프로젝트 / 출처별 분포", "",
        "| 프로젝트 / 출처 | 의사결정 (`decision`) | 프롬프트 (`prompt`) | 에이전트 (`agent`) | 스킬/훅 (`skill`) | 설계/구현 (`design`) | 운영/보안 (`ops-sec`) | 합계 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for project in sorted(items_by_project.keys()):
        project_items = items_by_project[project]
        counts: dict[str, int] = defaultdict(int)
        for item in project_items:
            counts[item.category] += 1
        lines.append(
            f"| **{escape_md_table(project)}** | {counts['decision']} | {counts['prompt']} | {counts['agent']} "
            f"| {counts['skill']} | {counts['design']} | {counts['ops-sec']} | **{len(project_items)}** |"
        )

    lines.extend([
        "", "---", "", "## 🔍 3. 관점별 상세 파일 목록 및 추출 원본 위치", "",
        "> **파일명 규칙**: `{관점코드}__{출처_상대경로_슬러그}` 형태로 단일 폴더에 평탄(flat)하게 저장됩니다.",
        "> **추출된 원본 경로**를 클릭하면 실제 프로젝트의 원본 파일이 열리고, **수집된 플랫 파일명**을 클릭하면 중앙 저장소 사본이 열립니다.", "",
    ])
    for category_key, (category_title, category_description) in CATEGORY_META.items():
        category_items = sorted(items_by_category[category_key], key=lambda item: (item.project, item.display_rel_path))
        lines.extend([
            f'<a id="cat-{category_key}"></a>',
            f"### {category_title} ({len(category_items)}개)",
            f"_{category_description}_", "",
        ])
        if not category_items:
            lines.append("- _수집된 파일이 없습니다._\n")
            continue
        lines.extend(["| 프로젝트/출처 | 세부 분류 | 추출된 원본 경로 (Source) | 수집된 플랫 파일명 (Collected) | 형식 | 크기 | 수정일 |", "| :--- | :--- | :--- | :--- | :--- | ---: | :--- |"])
        for collected_item in category_items:
            extension_label = collected_item.extension or "script"
            lines.append(
                f"| `{escape_md_table(collected_item.project)}` | `{collected_item.subcategory}` | "
                f"[`{escape_md_table(collected_item.display_rel_path)}`]({to_masked_file_uri(collected_item.source_path, home_dir=home_dir)}) | "
                f"[`{escape_md_table(collected_item.flat_filename)}`]({to_masked_file_uri(target_dir / collected_item.flat_filename, home_dir=home_dir)}) | "
                f"`{extension_label}` | {format_size(collected_item.size_bytes)} | {collected_item.modified_at} |"
            )
        lines.append("")


def _render_root_readme_markdown(
    summary_counts: _IndexSummaryCounts,
    items_by_category: dict[str, list[CollectedItem]],
    include_global: bool,
    now_str: str,
) -> str:
    """타겟 루트 README.md 본문을 생성한다."""
    trajectory_stats = summary_counts.trajectory_stats
    readme_lines: list[str] = [
        "# 🗂️ central-docs — 소프트웨어 엔지니어링 · 의사결정 · 프롬프트 중앙 아카이브", "",
        "[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](./LICENSE)", "",
        "`coralstay` 워크스페이스의 전 저장소 아키텍처·의사결정(ADR/Task/Dead-end)·에이전트 규칙·스킬과 멀티 에이전트(Claude Code · Antigravity · Codex · Cursor) 실행 중 축적된 프롬프트 코퍼스, 그리고 보유 도서·논문 234건의 공인 서지(`ISBN-13` · `DOI` · `arXiv`) 검증 대장을 단일 계층 구조(`L0`~`L4`)로 통합 보존하는 공개 아카이브입니다. ([`central-docs-collector`](https://github.com/coralstay/central-docs-collector)가 자동 생성·정화)",
        "", f"- **최종 스냅샷**: `{now_str}`",
        f"- **수집 자산 수**: **{summary_counts.total_count:,}개** (마크다운 `{summary_counts.markdown_count:,}개` / 설정·스크립트·데이터셋 `{summary_counts.non_markdown_count:,}개`)",
        f"- **영구 보존 프롬프트**: **{summary_counts.prompt_count:,}건** (원본 30일 TTL 만료분 Append-only 승계 포함)",
        "", "## 🧭 핵심 진입점 (GitHub 상대 경로 바로가기)", "",
        "| 구분 | 파일 / 디렉터리 | 역할 및 수록 내용 |", "| :--- | :--- | :--- |",
        "| **전체 파일 색인** | [`INDEX.md`](./INDEX.md) | 6대 관점별·프로젝트별 전체 수집 파일 목록 및 해시 색인 |",
        "| **프롬프트 5계층 헌장** | [`PROMPT_HIERARCHY.md`](./PROMPT_HIERARCHY.md) · [`prompt-hierarchy/`](./prompt-hierarchy/) | `L0(헌법) > L1(저장소 맥락) > L2(스킬·훅) > L3(작업 의도) > L4(실행 흔적)` 5계층 분류 체계 |",
        "| **의사결정 통합 색인** | [`DECISIONS_INDEX.md`](./DECISIONS_INDEX.md) · [`by-repo/`](./by-repo/) | 저장소별 아키텍처 결정(ADR), 백로그 카드, 마찰(Friction)·Dead-end 및 서명 커밋 로그 |",
        "| **보유 서재 234권 대장** | [`references/verified-library-catalog.md`](./references/verified-library-catalog.md) | 보유 도서 211권(`ISBN-13` 체크섬 100% 검증 + 판권지 실물 Vision OCR 206권) · 논문 13편(`DOI`/`arXiv`) · 전자책 10종 구매·소장 추정 대장 |",
        "| **핵심 문헌 읽기 노트** | [`references/README.md`](./references/README.md) | Chip Huyen *AI Engineering*(2025) 및 프롬프트 계층 설계 논문 9편 한국어 읽기 노트 (원문 PDF 미포함) |",
        "| **완전성 · 정화 감사** | [`COVERAGE_AUDIT.md`](./COVERAGE_AUDIT.md) | 워크스페이스 전수 분류 누락 `0건` 검증 및 다계층 민감정보·개인정보 정화(Redaction) 통계 |",
    ]
    if include_global:
        readme_lines.extend([
            f"| **L4 세션 실행 궤적** | [`trajectories/README.md`](./trajectories/README.md) · [`trajectories/data/`](./trajectories/data/) | **Antigravity · Claude Code 주 세션 {trajectory_stats.session_count:,}개** ({trajectory_stats.event_count:,} 스텝) — 사용자 입력 · 에이전트 응답/생성 프롬프트 전문 · 도구 실행 기록 (400 KB 분할 MD + JSONL) |",
            "| **프롬프트 공개 쇼케이스** | [`prompts/README.md`](./prompts/README.md) · [`prompts/data/claude-and-antigravity.jsonl`](./prompts/data/claude-and-antigravity.jsonl) | **Claude Code · Antigravity 전체 프롬프트** — GitHub 웹 즉시 렌더링용 400 KB 이하 월별 분할 마크다운 + 정화 Raw JSONL |",
            "| **프롬프트 시계열 Record** | [`prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md`](./prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md) | 도구·프로젝트 횡단 전체 사용자 프롬프트 단일 통합본 |",
            "| **정규화 데이터셋** | [`prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl`](./prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl) | 정화 완료된 전체 프롬프트 정규화 JSONL 데이터셋 |",
        ])
    readme_lines.extend(["", "## 📊 6대 수집 관점 요약", "", "| 관점 코드 | 관점 명칭 | 설명 | 파일 수 |", "| :--- | :--- | :--- | ---: |"])
    for category_key, (category_title, category_description) in CATEGORY_META.items():
        readme_lines.append(f"| `{category_key}` | {category_title} | {category_description} | **{len(items_by_category[category_key]):,}개** |")
    readme_lines.extend([
        "", "## 🛡️ 공개 정화(Redaction) 및 저작권 원칙", "",
        "- **개인정보 · 시크릿 제로(Zero-Leak)**: 수집 과정에서 개인키·API 토큰·비공개 클라우드 링크·주민등록번호·연락처·증명서 번호·개인 이메일·로컬 호스트 계정명·사설 IP/MAC/VM 식별자·제3자 실명 및 비공개 기관명은 다계층 필터를 통해 자동 마스킹됩니다.",
        "- **저작권 준수(Zero-Copyright-Leak)**: 도서·논문 원문 PDF/HTML 및 서적 목차 덤프는 수집에서 원천 차단되며, 공식 서지 식별자(`ISBN-13`·`DOI`·`arXiv`)와 직접 작성한 요약 노트만 수록합니다.",
        "- **라이선스**: [`AGPL-3.0-only`](./LICENSE)", "",
    ])
    return "\n".join(readme_lines)


def generate_index_markdown(
    target_dir: Path,
    workspace_root: Path,
    items: list[CollectedItem],
    prompt_count: int = 0,
    include_global: bool = True,
    trajectory_stats: TrajectoryStats | tuple[int, int] | None = None,
    runtime_context: RuntimeContext | None = None,
) -> Path:
    """통합 목차(INDEX.md), 공개 대문(README.md), LICENSE를 원자적으로 생성한다."""
    effective_context = runtime_context or RuntimeContext()
    now_str = effective_context.current_local_timestamp()
    index_path = target_dir / "INDEX.md"

    items_by_category, items_by_project, md_total = _group_items_single_pass(items)
    summary_counts = _IndexSummaryCounts(
        total_count=len(items),
        markdown_count=md_total,
        non_markdown_count=len(items) - md_total,
        prompt_count=prompt_count,
        trajectory_stats=TrajectoryStats.coerce(trajectory_stats),
    )

    lines = _render_index_header_lines(
        target_dir, workspace_root, summary_counts, include_global, now_str, effective_context.home_dir
    )
    _append_index_tables(lines, target_dir, items_by_category, items_by_project, effective_context.home_dir)
    with scoped_write_security(target_root=target_dir):
        write_text_atomic_if_changed(index_path, "\n".join(lines), ignore_timestamp_line=True)

        readme_text = _render_root_readme_markdown(summary_counts, items_by_category, include_global, now_str)
        write_text_atomic_if_changed(target_dir / "README.md", readme_text, ignore_timestamp_line=True)

        destination_license_path = target_dir / "LICENSE"
        if LICENSE_PATH.is_file() and not destination_license_path.is_file():
            copy_file_atomic_if_changed(LICENSE_PATH, destination_license_path)
    return index_path


# ======== 노트 ========
# 1 O(N) 단일 패스 집계 최적화
#   설명: 기존 프로젝트 수 P * 전체 항목 N 중첩 스캔(O(P*N))을 defaultdict 1-pass O(N)으로 개선했다(EC-24).
#   관련: Code Complete 2 Ch.25 (성능 전략), 데이터 중심 어플리케이션 설계 Ch.1
#   개념: 시간복잡도 최적화, 단일 패스 집계
