# ---
# title: collector/writers/references.py
# description: references/ 라이브러리(Chip Huyen·논문·234권 서지 대장·읽기 노트) 라이터 (중첩 <=3단·SSOT 관리파일 목록) (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 _sync_verified_catalog_and_notes의 실중첩 깊이가 4단(FF-03 MUST 위반)이었고,
#   관리 레퍼런스 파일 목록이 cleanup.py와 중복 하드코딩되어 있었다.
#   서지 대장 동기화·노트 정화를 개별 헬퍼로 분해하고 config.MANAGED_REFERENCE_FILENAMES SSOT를 공유한다.
#   참고 도서: 클린 소프트웨어 Ch.11 (DIP), 리팩터링 2판 Ch.6 (Extract Function·Introduce Parameter Object),
#   Building Evolutionary Architectures 2nd Ed. (FF-03), Code Complete 2 Ch.8·19, 실용주의 프로그래머 (DRY).
#   참고 표준: POSIX.1-2024 EACCES 처리, ISO/IEC 25010:2023.
# [동작] RedactionContext와 RuntimeContext를 주입받아 234권 대장 동기화, 읽기 노트 정화(활성 시),
#   Chip Huyen·핵심 논문·레퍼런스 README.md를 원자적으로 작성하며 사용자 커스텀 파일을 영구 보존한다.
# [확인] test_central_docs_collector.py, test_resilience_quality.py (EC-10·FI-2),
#   test_advanced_quality.py (FF-03 중첩<=3 피트니스)로 검증한다.
# [한계] 원문 PDF/HTML/초록 전문 사본은 저작권 원칙상 수집·생성하지 않는다.
from __future__ import annotations

import contextlib
from pathlib import Path

from collector.config import MANAGED_REFERENCE_FILENAMES
from collector.filesystem import write_text_atomic_if_changed
from collector.hierarchy_specs import (
    CHIP_HUYEN_REFERENCES,
    HIERARCHY_REFERENCES,
    PAPER_LICENSE_MAP,
)
from collector.markdown import to_masked_file_uri
from collector.models import RedactionContext
from collector.path_security import (
    ensure_safe_dir_under_root,
    has_symlink_under_root,
    is_safe_non_symlink_scoped_file,
    read_text_nofollow,
    scoped_write_security,
)
from collector.redaction import sanitize_public_text
from collector.runtime import RuntimeContext
from collector.text_utils import format_size, normalize_unicode_nfc

_MANAGED_REFERENCE_NAMES: frozenset[str] = frozenset(MANAGED_REFERENCE_FILENAMES)


def _list_safe_files(
    directory: Path,
    pattern: str | None = None,
    excluded: frozenset[str] = frozenset(),
    allowed_root: Path | None = None,
) -> list[Path]:
    """디렉터리 내 숨김·심링크·차단/*.bak 파일과 권한 오류를 안전하게 걸러 정렬된 파일 목록을 반환한다 (EC-13)."""
    effective_root = allowed_root or directory
    if directory.is_symlink() or not directory.is_dir() or has_symlink_under_root(directory, effective_root):
        return []
    try:
        entries = list(directory.glob(pattern) if pattern else directory.iterdir())
    except OSError:
        return []
    visible: list[Path] = []
    for entry in entries:
        with contextlib.suppress(OSError):
            if (
                not entry.name.startswith(".")
                and entry.name not in excluded
                and is_safe_non_symlink_scoped_file(entry, effective_root)
            ):
                visible.append(entry)
    return sorted(visible, key=lambda path_obj: (normalize_unicode_nfc(str(path_obj)), str(path_obj)))


def _write_sanitized_catalog(
    candidate_source_path: Path,
    verified_catalog_dest_path: Path,
    redaction: RedactionContext,
    home_dir: Path,
) -> None:
    """단일 서지 대장 원본을 O_NOFOLLOW로 읽어 필요 시 공개 정화해 원자 기록한다."""
    with contextlib.suppress(OSError, UnicodeDecodeError):
        raw_catalog = read_text_nofollow(candidate_source_path, encoding="utf-8")
        final_catalog = (
            sanitize_public_text(raw_catalog, custom_rules=redaction.custom_rules, stats=redaction.stats, home_dir=home_dir)
            if redaction.enabled else raw_catalog
        )
        write_text_atomic_if_changed(verified_catalog_dest_path, final_catalog)


def _sanitize_single_note_file(
    note_path: Path,
    references_dir: Path,
    redaction: RedactionContext,
    home_dir: Path,
) -> None:
    """단일 논문 읽기 노트 파일을 심링크 검증·O_NOFOLLOW로 읽어 공개 정화하고 변경 시 원자 기록한다."""
    if not is_safe_non_symlink_scoped_file(note_path, references_dir):
        return
    with contextlib.suppress(OSError, UnicodeDecodeError):
        original_note = read_text_nofollow(note_path, encoding="utf-8")
        cleaned_note = sanitize_public_text(
            original_note, custom_rules=redaction.custom_rules, stats=redaction.stats, home_dir=home_dir
        )
        if cleaned_note != original_note:
            write_text_atomic_if_changed(note_path, cleaned_note)


def _sync_verified_catalog_and_notes(  # ---- 1
    references_dir: Path,
    workspace_base: Path,
    redaction: RedactionContext,
    home_dir: Path,
) -> Path:
    """234권 서지 대장을 심링크/*.bak 검증 후 동기화하고, sanitize=True일 때만 커스텀 규칙과 함께 정화한다."""
    garden_root = workspace_base.parent / "github-gardenning"
    verified_catalog_candidates = (
        (garden_root / "prompt-methods" / "09-verified-234-library-isbn-and-provenance-ledger.md", garden_root),
        (workspace_base / "freeride" / "doctree" / "docs" / "VERIFIED_LIBRARY_CATALOG.md", workspace_base),
    )
    verified_catalog_dest_path = references_dir / "verified-library-catalog.md"
    matched_source_path = next(
        (
            candidate
            for candidate, candidate_root in verified_catalog_candidates
            if is_safe_non_symlink_scoped_file(candidate, candidate_root)
        ),
        None,
    )
    if matched_source_path is not None:
        _write_sanitized_catalog(matched_source_path, verified_catalog_dest_path, redaction, home_dir)
    elif verified_catalog_dest_path.is_symlink() or verified_catalog_dest_path.is_file():
        with contextlib.suppress(OSError):
            verified_catalog_dest_path.unlink()

    if redaction.enabled:
        notes_dir = references_dir / "papers" / "notes"
        for note_path in _list_safe_files(notes_dir, pattern="*.md", allowed_root=references_dir):
            _sanitize_single_note_file(note_path, references_dir, redaction, home_dir)
    return verified_catalog_dest_path


def _write_chip_huyen_reference_md(target_dir: Path, references_dir: Path, now_str: str, home_dir: Path) -> None:
    """references/chip-huyen-ai-engineering.md를 생성한다."""
    chip_huyen_md_lines: list[str] = [
        "# 📚 Chip Huyen — AI Engineering & Prompt Engineering 레퍼런스 모음", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **상위 목차**: [`references/README.md`](./README.md) · [`PROMPT_HIERARCHY.md`]({to_masked_file_uri(target_dir / 'PROMPT_HIERARCHY.md', home_dir=home_dir)}) · [`prompt-hierarchy/`]({to_masked_file_uri(target_dir / 'prompt-hierarchy', home_dir=home_dir)})",
        "", "## 1. Chip Huyen 공식 링크 전수 목록", "",
        "| 구분 | 제목 / 링크 | 핵심 내용 및 활용 지점 |", "| :--- | :--- | :--- |",
    ]
    for kind, title, url, desc in CHIP_HUYEN_REFERENCES:
        chip_huyen_md_lines.append(f"| `{kind}` | [{title}]({url}) | {desc} |")

    chip_huyen_md_lines.extend([
        "", "## 2. *AI Engineering* (O'Reilly, 2025) Ch.5–Ch.6 핵심 요약 (본 아카이브 적용 근거)", "",
        "1. **System Prompt vs. User Prompt 분리 (Ch.5)**: 전역 제약·역할·가드레일(`L0`)과 동적 작업 입력(`L3`)을 엄격히 분리.",
        "2. **Instruction Hierarchy (Ch.5 — Defensive Prompt Engineering)**: OpenAI *Wallace et al. (2024)* 인용 — `System > User > Model/Tool Output` 권한 계층으로 프롬프트 인젝션·탈옥 방어.",
        "3. **Prompt Anatomy (Ch.5)**: `Task Description(역할·지시·출력형식)` + `Examples(Few-shot)` + `Task Input(입력 데이터)` 3요소 구조화.",
        "4. **위치 편향(Position Bias, Ch.5)**: *Lost in the Middle (Liu et al., 2023)* 근거 — 긴 평탄 텍스트 중간에 묻히지 않도록 핵심 규약을 경계 위치에 배치.",
        "5. **프롬프트 코드 분리 · 카탈로그 · 버전 관리 (Ch.5 — Organizing and Versioning Prompts)**: 프롬프트를 코드 문자열에서 분리해 독립 카탈로그(`L2`)로 버전 관리·테스트·롤백.",
        "6. **RAG & 에이전트 메모리 계층 (Ch.6)**: 유한 컨텍스트 윈도우를 극복하기 위해 단기 컨텍스트(`L3`)와 외부 장기 메모리(`L1`)·검색/관측(`L4`)을 계층적으로 운영.", "",
    ])
    local_archive_files = _list_safe_files(references_dir / "chip-huyen", allowed_root=references_dir)
    if local_archive_files:
        chip_huyen_md_lines.extend(["## 3. 로컬 저장 공식 아카이브 (`references/chip-huyen/`)", "", "| 파일 | 크기 | 바로가기 |", "| :--- | ---: | :--- |"])
        for local_archive_file in local_archive_files:
            with contextlib.suppress(OSError):
                chip_huyen_md_lines.append(
                    f"| `{local_archive_file.name}` | {format_size(local_archive_file.stat().st_size)} | "
                    f"[열기]({to_masked_file_uri(local_archive_file, home_dir=home_dir)}) |"
                )
        chip_huyen_md_lines.append("")
    write_text_atomic_if_changed(references_dir / "chip-huyen-ai-engineering.md", "\n".join(chip_huyen_md_lines), ignore_timestamp_line=True)


def _write_papers_reference_md(references_dir: Path, now_str: str, home_dir: Path) -> tuple[list[Path], Path]:
    """references/prompt-hierarchy-papers.md를 생성하고 노트 파일 목록과 BibTeX 경로를 반환한다."""
    notes_dir = references_dir / "papers" / "notes"
    bibliography_file = references_dir / "papers" / "BIBLIOGRAPHY.bib"
    note_files = _list_safe_files(notes_dir, pattern="*.md", allowed_root=references_dir)

    papers_md_lines: list[str] = [
        "# 🎓 프롬프트 · 컨텍스트 계층구조 핵심 논문 & 엔지니어링 문헌", "",
        f"- **최종 갱신**: `{now_str}`",
        "- **저작권 원칙**: `coralstay-software-factory/design/참고-노트/README.md` 기준 준수 — **원문 PDF·HTML·초록 전문 사본을 보관하지 않고**, 원문 URL 링크·정확한 라이선스·자기 말로 쓴 한국어 읽기 노트만 보관합니다.",
        "- **상위 목차**: [`references/README.md`](./README.md) · [`chip-huyen-ai-engineering.md`](./chip-huyen-ai-engineering.md)",
    ]
    if is_safe_non_symlink_scoped_file(bibliography_file, references_dir):
        papers_md_lines.append(f"- **공식 BibTeX 서지 메타데이터**: [`papers/BIBLIOGRAPHY.bib`]({to_masked_file_uri(bibliography_file, home_dir=home_dir)})")
    papers_md_lines.extend([
        "", "## 핵심 논문 및 가이드 목록 (원문 링크 · 라이선스 · 자기 말 읽기 노트)", "",
        "| # | 저자 / 연도 | 논문 · 문헌 (원문 링크) | 라이선스 | 읽기 노트 | 핵심 근거 및 본 아카이브(`L0`~`L4`) 반영 지점 |",
        "| :-: | :--- | :--- | :--- | :--- | :--- |",
    ])
    for index, (author, title, url, summary) in enumerate(HIERARCHY_REFERENCES, start=1):
        license_label = next(
            (license_value for url_key, license_value in PAPER_LICENSE_MAP.items() if url_key in url),
            "확인 필요",
        )
        prefix = f"{index:02d}-"
        matching_note = next((note_file for note_file in note_files if note_file.name.startswith(prefix)), None)
        note_column = f"[읽기 노트]({to_masked_file_uri(matching_note, home_dir=home_dir)})" if matching_note else "-"
        papers_md_lines.append(f"| {index:02d} | **{author}** | [{title}]({url}) | `{license_label}` | {note_column} | {summary} |")
    papers_md_lines.append("")
    write_text_atomic_if_changed(references_dir / "prompt-hierarchy-papers.md", "\n".join(papers_md_lines), ignore_timestamp_line=True)
    return note_files, bibliography_file


def _write_references_readme_md(
    target_dir: Path,
    references_dir: Path,
    verified_catalog_dest_path: Path,
    bibliography_file: Path,
    now_str: str,
    home_dir: Path,
) -> None:
    """references/README.md를 생성한다 (사용자 추가 커스텀 파일 보존·색인)."""
    custom_reference_files = _list_safe_files(references_dir, excluded=_MANAGED_REFERENCE_NAMES, allowed_root=references_dir)
    readme_md_lines: list[str] = [
        "# 📖 Central Docs 레퍼런스 라이브러리 (`references/`)", "",
        f"- **최종 갱신**: `{now_str}`",
        "- **저작권 원칙**: 원문 PDF · 원문 HTML · 원문 초록 전문 사본은 저장소에 두지 않습니다. 공식 원문 링크, 서지 메타데이터(`BIBLIOGRAPHY.bib`), 자기 말로 요약한 한국어 읽기 노트만 보관합니다.",
        "- **보존 정책**: 자동 생성 목차 3종은 매 수집마다 최신화되며, `papers/notes/` 및 직접 추가하신 커스텀 노트는 재수집(`launchd`·`--clean-all` 포함) 시 삭제되지 않고 보존됩니다.",
        "", "## 1. 마스터 레퍼런스 목차", "", "| 파일 | 설명 |", "| :--- | :--- |",
        f"| [`chip-huyen-ai-engineering.md`]({to_masked_file_uri(references_dir / 'chip-huyen-ai-engineering.md', home_dir=home_dir)}) | Chip Huyen *AI Engineering*(2025) 공식 도서·GitHub(`aie-book`)·블로그·Ch.5 추천 도구 링크 15종 및 자기 말 Ch.5–6 요약 |",
        f"| [`prompt-hierarchy-papers.md`]({to_masked_file_uri(references_dir / 'prompt-hierarchy-papers.md', home_dir=home_dir)}) | 9종 핵심 문헌 요약표 · 정확한 라이선스 표기 · 원문 링크 · 자기 말 한글 읽기 노트 9편 직링크 |",
    ]
    if verified_catalog_dest_path.is_file():
        readme_md_lines.append(
            f"| [`verified-library-catalog.md`]({to_masked_file_uri(verified_catalog_dest_path, home_dir=home_dir)}) | 보유 도서·논문 234건 전수 `ISBN-13` / `DOI` / `arXiv` 체크섬·공인 서지 일치 검증 및 소장 시점 증빙 대장 |"
        )
    readme_md_lines.extend([
        "", "## 2. 연결된 프롬프트 계층 디렉터리", "",
        f"- 🏛️ **[프롬프트 5계층 디렉터리 (`prompt-hierarchy/`)]({to_masked_file_uri(target_dir / 'prompt-hierarchy', home_dir=home_dir)})**",
        f"- 📑 **[프롬프트 계층 요약 (`PROMPT_HIERARCHY.md`)]({to_masked_file_uri(target_dir / 'PROMPT_HIERARCHY.md', home_dir=home_dir)})**", "",
    ])
    note_list = _list_safe_files(references_dir / "papers" / "notes", allowed_root=references_dir)
    if note_list:
        readme_md_lines.extend(["## 3. 핵심 문헌별 자기 말 읽기 노트 (`papers/notes/`)", "", "| 파일 | 크기 | 바로가기 |", "| :--- | ---: | :--- |"])
        for note_file in note_list:
            with contextlib.suppress(OSError):
                readme_md_lines.append(f"| `{note_file.name}` | {format_size(note_file.stat().st_size)} | [열기]({to_masked_file_uri(note_file, home_dir=home_dir)}) |")
        readme_md_lines.append("")
    if is_safe_non_symlink_scoped_file(bibliography_file, references_dir):
        with contextlib.suppress(OSError):
            readme_md_lines.extend(["## 4. 서지 인용 메타데이터", "", f"- 🧾 [`papers/BIBLIOGRAPHY.bib`]({to_masked_file_uri(bibliography_file, home_dir=home_dir)}) ({format_size(bibliography_file.stat().st_size)})", ""])
    if custom_reference_files:
        readme_md_lines.extend(["## 사용자 추가 레퍼런스", ""])
        for custom_reference_file in custom_reference_files:
            readme_md_lines.append(f"- [`{custom_reference_file.name}`]({to_masked_file_uri(custom_reference_file, home_dir=home_dir)})")
        readme_md_lines.append("")
    write_text_atomic_if_changed(references_dir / "README.md", "\n".join(readme_md_lines), ignore_timestamp_line=True)


def write_references_directory(
    target_dir: Path,
    workspace_root: Path | None = None,
    redaction_context: RedactionContext | None = None,
    runtime_context: RuntimeContext | None = None,
) -> Path:
    """references/ 디렉터리를 생성하고 정화 컨텍스트에 맞춰 서지·논문·목차를 동기화한다."""
    effective_context = runtime_context or RuntimeContext()
    redaction = redaction_context or RedactionContext(enabled=True)
    references_dir = target_dir / "references"
    ensure_safe_dir_under_root(references_dir, target_dir, unlink_symlink=True)
    now_str = effective_context.current_local_timestamp()
    workspace_base = workspace_root or effective_context.default_workspace_dir

    with scoped_write_security(target_root=target_dir):
        verified_catalog_dest_path = _sync_verified_catalog_and_notes(
            references_dir, workspace_base, redaction, effective_context.home_dir
        )
        _write_chip_huyen_reference_md(target_dir, references_dir, now_str, effective_context.home_dir)
        _, bibliography_file = _write_papers_reference_md(references_dir, now_str, effective_context.home_dir)
        _write_references_readme_md(
            target_dir, references_dir, verified_catalog_dest_path, bibliography_file, now_str, effective_context.home_dir
        )
    return references_dir


# ======== 노트 ========
# 1 RedactionContext 주입 및 중첩 <=3단 분해
#   설명: verified-library-catalog.md와 papers/notes/*.md 정화 로직을 전용 헬퍼로 분리해
#     실중첩 깊이를 4단 -> 2단으로 낮추고 custom_rules·--no-sanitize를 일관 존중한다(EC-10).
#   관련: 클린 소프트웨어 Ch.11 (DIP), Building Evolutionary Architectures 2nd Ed. (FF-03)
#   개념: 의존성 역전(DIP), 실중첩 통제(FF-03)
