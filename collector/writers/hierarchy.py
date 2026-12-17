# ---
# title: collector/writers/hierarchy.py
# description: 최상위 prompt-hierarchy/ 5계층 디렉터리(LAYER_SPEC·LAYER_INDEX·실물 하드링크) 및 PROMPT_HIERARCHY.md 라이터 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 hierarchy.py의 _write_layer_index_md가 4-튜플(extra_sections)과 2-튜플(now_str_and_home)로
#   Connascence of Position을 유발했다. 명명 Parameter Object(_LayerIndexContext)로 대체해 가독성과
#   타입 안전성을 강화한다.
#   참고 도서: 리팩터링 2판 Ch.6 (Introduce Parameter Object·Extract Function), 클린 소프트웨어 Ch.8 (SRP),
#   소프트웨어 아키텍처 The Hard Parts (Connascence of Position 제거), 읽기 쉬운 코드 Ch.2-3.
#   참고 표준: POSIX.1-2024 rename(2) atomicity, Wallace et al. (2024, arXiv:2404.13208).
# [동작] prompt-hierarchy/00-L0..04-L4 하위에 실물 파일 하드링크, LAYER_SPEC.md, LAYER_INDEX.md,
#   README.md 및 루트 PROMPT_HIERARCHY.md를 원자적으로 동기화한다.
# [확인] test_central_docs_collector.py, test_resilience_quality.py (CC-4 동시 리더 원자성)로 검증한다.
# [한계] by-repo/ 및 COVERAGE_AUDIT.md가 선행 생성되어 있을 때 해당 파일들을 L3/L4에 자동 링크한다.
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from collector.buckets import sanitize_bucket_path
from collector.classifier import classify_hierarchy_layer
from collector.config import L1_DECISION_SUBCATS
from collector.filesystem import (
    atomic_hardlink_or_copy,
    prune_stale_tree,
    write_text_atomic_if_changed,
)
from collector.hierarchy_specs import (
    HIERARCHY_LAYER_META,
    HIERARCHY_LAYER_SPECS,
    HIERARCHY_REFERENCES,
)
from collector.markdown import escape_md_table, to_masked_file_uri
from collector.models import CollectedItem, GitCommitRecord, PromptRecord
from collector.path_security import (
    ensure_safe_dir_under_root,
    is_safe_non_symlink_scoped_file,
    scoped_write_security,
)
from collector.runtime import RuntimeContext
from collector.text_utils import is_safe_single_filename, normalize_unicode_nfc

if TYPE_CHECKING:
    CommitsMapInput = Mapping[str, Sequence[GitCommitRecord | Mapping[str, object]]]


@dataclass(frozen=True)
class _LayerIndexContext:
    """LAYER_INDEX.md 렌더링에 필요한 명명 Parameter Object (익명 4-튜플/2-튜플 대체)."""

    placed_repo_prompts: list[tuple[str, Path]]
    placed_repo_commits: list[tuple[str, int, Path]]
    prompt_count: int
    total_commits: int
    now_str: str
    home_dir: Path


def _resolve_layer_subfolder(layer_key: str, collected_item: CollectedItem) -> str:
    """단일 수집 항목이 prompt-hierarchy/<layer>/ 아래 어느 하위 폴더에 배치될지 결정한다."""
    if layer_key in {"L0-system-policy", "L2-skills-tools"}:
        return "files"
    if layer_key == "L1-repo-context":
        return "decisions" if collected_item.subcategory in L1_DECISION_SUBCATS else "docs"
    if layer_key == "L3-intent-prompts":
        if collected_item.category == "prompt":
            return "prompts"
        if collected_item.subcategory == "backlog-task":
            return "tasks"
        return "plans"
    return "logs"


def _place_layer_items(
    target_dir: Path,
    layer_path: Path,
    layer_key: str,
    layer_items: list[CollectedItem],
    keep_files: set[Path],
) -> dict[str, Path]:
    """해당 계층의 평탄 파일들을 단일 파일명·경계 검증 후 원자적 하드링크/복사로 배치한다."""
    placed_map: dict[str, Path] = {}
    for collected_item in layer_items:
        if not is_safe_single_filename(collected_item.flat_filename):
            continue
        source_flat = target_dir / collected_item.flat_filename
        if not is_safe_non_symlink_scoped_file(source_flat, target_dir):
            continue
        sub_folder = _resolve_layer_subfolder(layer_key, collected_item)
        dest_dir = ensure_safe_dir_under_root(layer_path / sub_folder, target_dir, unlink_symlink=True)
        dest_file = dest_dir / collected_item.flat_filename
        atomic_hardlink_or_copy(source_flat, dest_file)
        placed_map[collected_item.flat_filename] = dest_file
        keep_files.add(dest_file)
    return placed_map


def _place_l3_repo_prompts(
    target_dir: Path,
    layer_path: Path,
    layer_dir_name: str,
    keep_files: set[Path],
) -> list[tuple[str, Path]]:
    """by-repo/*/03-L3-intent-prompts/PROMPTS.md를 L3 prompts/by-repo/에 원자적으로 링크한다."""
    placed_repo_prompts: list[tuple[str, Path]] = []
    by_repo_root = target_dir / "by-repo"
    if not by_repo_root.is_dir():
        return placed_repo_prompts
    for repo_prompts_md_path in sorted(by_repo_root.rglob("PROMPTS.md"), key=lambda path_obj: (normalize_unicode_nfc(path_obj.as_posix()), path_obj.as_posix())):
        if repo_prompts_md_path.parent.name != layer_dir_name or not is_safe_non_symlink_scoped_file(repo_prompts_md_path, target_dir):
            continue
        rel_bucket = normalize_unicode_nfc(repo_prompts_md_path.parent.parent.relative_to(by_repo_root).as_posix())
        dest_dir = ensure_safe_dir_under_root(layer_path / "prompts" / "by-repo", target_dir, unlink_symlink=True)
        dest_prompts_path = dest_dir / f"{rel_bucket.replace('/', '__')}__PROMPTS.md"
        atomic_hardlink_or_copy(repo_prompts_md_path, dest_prompts_path)
        placed_repo_prompts.append((rel_bucket, dest_prompts_path))
        keep_files.add(dest_prompts_path)
    return placed_repo_prompts


def _place_l4_commits_and_audit(
    target_dir: Path,
    layer_path: Path,
    layer_dir_name: str,
    commits_by_repo: CommitsMapInput,
    keep_files: set[Path],
) -> list[tuple[str, int, Path]]:
    """저장소별 GIT_LOG.md와 COVERAGE_AUDIT.md를 L4 commits/ 및 logs/에 원자적으로 링크한다."""
    placed_repo_commits: list[tuple[str, int, Path]] = []
    sanitized_commit_counts: dict[str, int] = {}
    for raw_repo_key, commit_list in commits_by_repo.items():
        safe_repo_key = sanitize_bucket_path(raw_repo_key)
        sanitized_commit_counts[safe_repo_key] = sanitized_commit_counts.get(safe_repo_key, 0) + len(commit_list)
    for safe_repo_key, commit_count in sorted(sanitized_commit_counts.items()):
        source_git_log_path = target_dir / "by-repo" / safe_repo_key / layer_dir_name / "GIT_LOG.md"
        if is_safe_non_symlink_scoped_file(source_git_log_path, target_dir):
            commits_dir = ensure_safe_dir_under_root(layer_path / "commits", target_dir, unlink_symlink=True)
            dest_git_log_path = commits_dir / f"{safe_repo_key.replace('/', '__')}__GIT_LOG.md"
            atomic_hardlink_or_copy(source_git_log_path, dest_git_log_path)
            placed_repo_commits.append((safe_repo_key, commit_count, dest_git_log_path))
            keep_files.add(dest_git_log_path)
    audit_source_path = target_dir / "COVERAGE_AUDIT.md"
    if is_safe_non_symlink_scoped_file(audit_source_path, target_dir):
        logs_dir = ensure_safe_dir_under_root(layer_path / "logs", target_dir, unlink_symlink=True)
        audit_destination_path = logs_dir / "COVERAGE_AUDIT.md"
        atomic_hardlink_or_copy(audit_source_path, audit_destination_path)
        keep_files.add(audit_destination_path)
    return placed_repo_commits


def _write_layer_spec_md(layer_path: Path, layer_key: str, placed_count: int) -> Path:
    """계층별 규약·충돌해소·작성 템플릿(LAYER_SPEC.md)을 기록한다."""
    layer_dir_name, layer_title, layer_desc, layer_basis = HIERARCHY_LAYER_META[layer_key]
    spec = HIERARCHY_LAYER_SPECS[layer_key]
    spec_lines = [
        f"# {layer_title}", "",
        f"- **계층 코드**: `{layer_key}` (`{layer_dir_name}/`)",
        f"- **우선순위**: {spec['priority']}",
        f"- **역할**: {layer_desc}",
        f"- **충돌 해소 규칙**: {spec['conflict_rule']}",
        f"- **컨텍스트 배치 원칙**: {spec['placement_rule']}",
        f"- **표준 저장 경로**: {spec['storage_paths']}",
        f"- **문헌 근거**: {layer_basis}",
        f"- **배치된 실물 파일 목록**: [`LAYER_INDEX.md`](./LAYER_INDEX.md) ({placed_count:,}개)",
        "", "---", "", "## 표준 작성 템플릿 (Copy & Reuse)", "",
        "```markdown", spec["template"].rstrip(), "```", "",
    ]
    spec_path = layer_path / "LAYER_SPEC.md"
    write_text_atomic_if_changed(spec_path, "\n".join(spec_lines))
    return spec_path


def _write_layer_index_md(
    target_dir: Path,
    layer_path: Path,
    layer_key: str,
    layer_items: list[CollectedItem],
    placed_map: dict[str, Path],
    index_context: _LayerIndexContext,
) -> Path:
    """계층별 전 저장소 통합 자산 인덱스(LAYER_INDEX.md)를 기록한다."""
    layer_dir_name = HIERARCHY_LAYER_META[layer_key][0]
    home_dir = index_context.home_dir
    index_lines = [
        f"# 📑 `{layer_dir_name}` 전 저장소 통합 자산 인덱스", "",
        f"- **갱신 일시**: `{index_context.now_str}`",
        "- **규약 및 템플릿**: [`LAYER_SPEC.md`](./LAYER_SPEC.md)",
        f"- **배치된 실물 파일**: **{len(placed_map):,}개**", "",
    ]
    if layer_key == "L3-intent-prompts":
        _append_l3_index_section(
            index_lines, layer_path, index_context.prompt_count, index_context.placed_repo_prompts, home_dir
        )
    elif layer_key == "L4-execution-trace":
        _append_l4_index_section(
            index_lines, layer_path, index_context.total_commits, index_context.placed_repo_commits, home_dir
        )

    index_lines.extend(["## 📂 레이어 배치 실물 파일 상세 목록", ""])
    if not layer_items:
        index_lines.append("- _수집된 파일이 없습니다._")
    else:
        index_lines.extend(["| 프로젝트 / 출처 | 세부 분류 | 원본 경로 | 레이어 실물 파일 | 수정일 |", "| :--- | :--- | :--- | :--- | :--- |"])
        for collected_item in layer_items:
            placed_path = placed_map.get(collected_item.flat_filename, target_dir / collected_item.flat_filename)
            rel_placed = placed_path.relative_to(layer_path).as_posix() if placed_path.is_relative_to(layer_path) else collected_item.flat_filename
            index_lines.append(
                f"| `{escape_md_table(collected_item.project)}` | `{collected_item.subcategory}` | "
                f"[`{escape_md_table(collected_item.display_rel_path)}`]({to_masked_file_uri(collected_item.source_path, home_dir=home_dir)}) | "
                f"[`{escape_md_table(rel_placed)}`]({to_masked_file_uri(placed_path, home_dir=home_dir)}) | {collected_item.modified_at} |"
            )
    index_lines.append("")
    layer_index_path = layer_path / "LAYER_INDEX.md"
    write_text_atomic_if_changed(layer_index_path, "\n".join(index_lines), ignore_timestamp_line=True)
    return layer_index_path


def _append_l3_index_section(
    index_lines: list[str],
    layer_path: Path,
    prompt_count: int,
    placed_repo_prompts: list[tuple[str, Path]],
    home_dir: Path,
) -> None:
    """L3 LAYER_INDEX.md 상단에 프롬프트 아카이브 직링크 섹션을 추가한다."""
    index_lines.extend([
        "## 💬 4대 AI 도구 영구 보존 프롬프트 아카이브 (`prompts/` 실물 배치)", "",
        f"- **총 고유 프롬프트**: **{prompt_count:,}건** (저장소별 `PROMPTS.md` **{len(placed_repo_prompts)}개** 포함)",
        f"- 🕒 [전체 시계열 통합본 (`prompts/prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md`)]({to_masked_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md', home_dir=home_dir)})",
        f"- 🤖 [Claude Code 프로젝트별]({to_masked_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md', home_dir=home_dir)})",
        f"- 🚀 [Antigravity & Gemini 세션별]({to_masked_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md', home_dir=home_dir)})",
        f"- 🧭 [Codex & Cursor 모음]({to_masked_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md', home_dir=home_dir)})",
        f"- 🧾 [정규화 JSONL 데이터셋]({to_masked_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl', home_dir=home_dir)})", "",
    ])
    if placed_repo_prompts:
        index_lines.extend(["### 저장소별 프롬프트 모음 (`prompts/by-repo/`)", ""])
        for bucket_name, placed_prompts_path in placed_repo_prompts:
            index_lines.append(f"- `{bucket_name}`: [`{placed_prompts_path.name}`]({to_masked_file_uri(placed_prompts_path, home_dir=home_dir)})")
        index_lines.append("")


def _append_l4_index_section(
    index_lines: list[str],
    layer_path: Path,
    total_commits: int,
    placed_repo_commits: list[tuple[str, int, Path]],
    home_dir: Path,
) -> None:
    """L4 LAYER_INDEX.md 상단에 커밋·감사 직링크 섹션을 추가한다."""
    index_lines.extend([
        "## 🔎 저장소별 Git 커밋 이력 (`commits/`) & 완전성 감사 (`logs/`)", "",
        f"- 🛡️ **[완전성 · 누락 감사 리포트 (`logs/COVERAGE_AUDIT.md`)]({to_masked_file_uri(layer_path / 'logs' / 'COVERAGE_AUDIT.md', home_dir=home_dir)})**",
        f"- **총 추출 커밋**: **{total_commits:,}건** (**{len(placed_repo_commits)}개** Git 저장소)", "",
        "| 저장소 | 커밋 수 | 레이어 내 `GIT_LOG.md` |", "| :--- | ---: | :--- |",
    ])
    for repo_key, commit_count, placed_git_log_path in placed_repo_commits:
        index_lines.append(
            f"| `{escape_md_table(repo_key)}` | {commit_count:,} | "
            f"[`{placed_git_log_path.name}`]({to_masked_file_uri(placed_git_log_path, home_dir=home_dir)}) |"
        )
    index_lines.append("")


def _build_hierarchy_readme_header(target_dir: Path, now_str: str, home_dir: Path) -> list[str]:
    """prompt-hierarchy/README.md 상단 헌장 및 권한 우선순위 원칙 헤더를 생성한다."""
    return [
        "# 🏛️ 프롬프트 · 컨텍스트 5계층 헌장 및 통합 디렉터리 (`prompt-hierarchy/`)", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **문헌 · Chip Huyen 근거**: [`references/chip-huyen-ai-engineering.md`]({to_masked_file_uri(target_dir / 'references' / 'chip-huyen-ai-engineering.md', home_dir=home_dir)}) · [`references/prompt-hierarchy-papers.md`]({to_masked_file_uri(target_dir / 'references' / 'prompt-hierarchy-papers.md', home_dir=home_dir)})",
        f"- **저장소별 계층 트리**: [`by-repo/`]({to_masked_file_uri(target_dir / 'by-repo', home_dir=home_dir)})",
        "", "## 1. 권한 우선순위 및 충돌 해소 원칙", "", "```text",
        "L0 (System / Constitution)  >  L1 (Repo Spec & Memory)  >  L2 (Skills / Hooks)",
        "                            >  L3 (User Intent & Plans) >  L4 (Execution Trace / Observation)",
        "```", "",
        "- **상위 계층 불변 원칙**: 하위 계층 입력(사용자 즉흥 지시 `L3`, 외부 도구 출력 `L4`)은 상위 계층(`L0` 전역 규칙, `L1` 확정 ADR)을 암묵적으로 덮어쓸 수 없다.",
        "- **경계 배치 원칙**: 핵심 제약(`L0`)은 컨텍스트 시작점에, 현재 작업 의도(`L3`)는 종료점에 두어 *Lost in the Middle* 구간 손실을 최소화한다.",
        "- **승격 파이프라인**: `L4`(반복 실패·Dead-end) → `L1`(확정 ADR/메모리) → `L2`(재사용 스킬/훅) → `L0`(전역 불변 규칙) 순으로 지식을 결정화한다.",
        "", "## 2. 계층별 디렉터리 (규약 · 템플릿 · 전 저장소 통합 인덱스)", "",
        "| 계층 | 폴더 | 권한 등급 | 수집 현황 | 바로가기 |", "| :--- | :--- | :--- | ---: | :--- |",
    ]


def write_prompt_hierarchy_directory(
    target_dir: Path,
    items: list[CollectedItem],
    prompt_records: list[PromptRecord],
    commits_by_repo: CommitsMapInput,
    runtime_context: RuntimeContext | None = None,
) -> Path:
    """최상위 통합 prompt-hierarchy/ 5계층 디렉터리를 원자적으로 생성한다."""
    effective_context = runtime_context or RuntimeContext()
    hierarchy_root_dir = ensure_safe_dir_under_root(target_dir / "prompt-hierarchy", target_dir, unlink_symlink=True)
    now_str = effective_context.current_local_timestamp()
    total_commits = sum(len(entries) for entries in commits_by_repo.values())
    readme_lines = _build_hierarchy_readme_header(target_dir, now_str, effective_context.home_dir)

    keep_hierarchy_files: set[Path] = set()
    with scoped_write_security(target_root=target_dir):
        for layer_key, (layer_dir_name, layer_title, _, _) in HIERARCHY_LAYER_META.items():
            layer_path = ensure_safe_dir_under_root(hierarchy_root_dir / layer_dir_name, target_dir, unlink_symlink=True)
            layer_items = sorted(
                [item for item in items if (item.hierarchy_layer or classify_hierarchy_layer(item.category, item.subcategory, item.display_rel_path)) == layer_key],
                key=lambda item: (item.project, item.subcategory, item.display_rel_path),
            )
            placed_map = _place_layer_items(target_dir, layer_path, layer_key, layer_items, keep_hierarchy_files)
            placed_repo_prompts = _place_l3_repo_prompts(target_dir, layer_path, layer_dir_name, keep_hierarchy_files) if layer_key == "L3-intent-prompts" else []
            placed_repo_commits = _place_l4_commits_and_audit(target_dir, layer_path, layer_dir_name, commits_by_repo, keep_hierarchy_files) if layer_key == "L4-execution-trace" else []

            keep_hierarchy_files.add(_write_layer_spec_md(layer_path, layer_key, len(placed_map)))
            index_context = _LayerIndexContext(
                placed_repo_prompts=placed_repo_prompts, placed_repo_commits=placed_repo_commits,
                prompt_count=len(prompt_records), total_commits=total_commits, now_str=now_str, home_dir=effective_context.home_dir,
            )
            keep_hierarchy_files.add(_write_layer_index_md(target_dir, layer_path, layer_key, layer_items, placed_map, index_context))
            stat_str = f"{len(layer_items):,}개"
            if layer_key == "L3-intent-prompts":
                stat_str += f" + 프롬프트 {len(prompt_records):,}건"
            elif layer_key == "L4-execution-trace":
                stat_str += f" + 커밋 {total_commits:,}건"
            spec = HIERARCHY_LAYER_SPECS[layer_key]
            readme_lines.append(
                f"| {layer_title} | `{layer_dir_name}/` | {spec['priority']} | **{stat_str}** | "
                f"[규약·템플릿]({to_masked_file_uri(layer_path / 'LAYER_SPEC.md', home_dir=effective_context.home_dir)}) · "
                f"[전체 목록]({to_masked_file_uri(layer_path / 'LAYER_INDEX.md', home_dir=effective_context.home_dir)}) |"
            )

        readme_lines.append("")
        prompt_hierarchy_readme_path = hierarchy_root_dir / "README.md"
        write_text_atomic_if_changed(prompt_hierarchy_readme_path, "\n".join(readme_lines), ignore_timestamp_line=True)
        keep_hierarchy_files.add(prompt_hierarchy_readme_path)
    prune_stale_tree(hierarchy_root_dir, keep_hierarchy_files)
    return hierarchy_root_dir


def write_prompt_hierarchy_markdown(
    target_dir: Path,
    items: list[CollectedItem],
    prompt_count: int,
    commits_by_repo: CommitsMapInput,
    runtime_context: RuntimeContext | None = None,
) -> Path:
    """루트 PROMPT_HIERARCHY.md 계층 현황 요약 및 문헌 근거 문서를 생성한다."""
    effective_context = runtime_context or RuntimeContext()
    now_str = effective_context.current_local_timestamp()
    out_path = target_dir / "PROMPT_HIERARCHY.md"
    total_commits = sum(len(entries) for entries in commits_by_repo.values())

    lines: list[str] = [
        "# 🏛️ 프롬프트 · 컨텍스트 5계층 아카이브 (`PROMPT_HIERARCHY`)", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **총 수집 자산**: **{len(items):,}개** | **영구 보존 프롬프트(L3)**: **{prompt_count:,}건** | **Git 커밋(L4)**: **{total_commits:,}건**",
        f"- **프롬프트 계층 통합 디렉터리 (규약·템플릿·전수목록)**: [`prompt-hierarchy/`]({to_masked_file_uri(target_dir / 'prompt-hierarchy', home_dir=effective_context.home_dir)})",
        f"- **Chip Huyen & 논문 레퍼런스 디렉터리**: [`references/`]({to_masked_file_uri(target_dir / 'references', home_dir=effective_context.home_dir)}) ([Chip Huyen 링크 모음]({to_masked_file_uri(target_dir / 'references' / 'chip-huyen-ai-engineering.md', home_dir=effective_context.home_dir)}) · [핵심 논문]({to_masked_file_uri(target_dir / 'references' / 'prompt-hierarchy-papers.md', home_dir=effective_context.home_dir)}))",
        f"- **저장소별 계층 폴더**: [`by-repo/`]({to_masked_file_uri(target_dir / 'by-repo', home_dir=effective_context.home_dir)}) (각 저장소 아래 `00-L0`~`04-L4` 순 정렬)",
        "", "## 1. 5계층 구조 및 실시간 집계", "",
        "| 계층 | 폴더명 | 권한 · 성격 | 수집 현황 | 문헌 근거 |", "| :--- | :--- | :--- | ---: | :--- |",
    ]
    for layer_key, (layer_dir_name, layer_title, layer_desc, layer_basis) in HIERARCHY_LAYER_META.items():
        layer_count = sum(1 for item in items if (item.hierarchy_layer or classify_hierarchy_layer(item.category, item.subcategory, item.display_rel_path)) == layer_key)
        stat_str = f"{layer_count:,}개"
        if layer_key == "L3-intent-prompts":
            stat_str += f" + 프롬프트 {prompt_count:,}건"
        elif layer_key == "L4-execution-trace":
            stat_str += f" + 커밋 {total_commits:,}건"
        lines.append(f"| {layer_title} | `{layer_dir_name}/` | {layer_desc} | **{stat_str}** | {layer_basis} |")

    lines.extend([
        "", "## 2. 왜 이 계층을 쓰는가 — Chip Huyen 저서 및 논문 근거", "",
        "> **Chip Huyen, _AI Engineering_ (O'Reilly, 2025)** Ch.5(*Prompt Engineering*)는 **System Prompt vs User Prompt 분리**, **Instruction Hierarchy**(OpenAI Wallace et al. 2024 인용), **위치 편향(Lost in the Middle)**, **프롬프트의 코드 분리·카탈로그·버전 관리**를 다루며, Ch.6(*RAG and Agents*)에서 **에이전트 메모리·컨텍스트 구성**을 다룹니다. 아래 5계층(`L0`→`L4`)은 이 프레임워크에 최신 소프트웨어 공학·컨텍스트 공학 논문을 결합해 개인 워크스페이스 전체에 적용한 실전 아키텍처입니다.",
        "", "| 저자 / 연도 | 저서 · 논문 제목 | 핵심 근거 및 본 아카이브 반영 지점 |", "| :--- | :--- | :--- |",
    ])
    for author, title, url, summary in HIERARCHY_REFERENCES:
        lines.append(f"| **{author}** | [{title}]({url}) | {summary} |")

    with scoped_write_security(target_root=target_dir):
        write_text_atomic_if_changed(out_path, "\n".join(lines) + "\n", ignore_timestamp_line=True)
    return out_path
