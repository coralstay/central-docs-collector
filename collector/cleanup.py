# ---
# title: collector/cleanup.py
# description: 타겟 디렉터리 안전 가드레일(EC-19) 및 Path Traversal 방어 잔여 관리 파일 정리 모듈 (L4 Domain Ops)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 cleanup.py의 validate_target_dir(실중첩 4단)와 purge_legacy_managed_files(실중첩 5단·CC=19) 및
#   prune_stale_root_artifacts(CC=22)가 FF-03 피트니스 기준을 초과했고, 관리 디렉터리/파일 목록이
#   pipeline.py·references.py와 중복 하드코딩되어 있었다. 헬퍼 분해와 config SSOT 적용으로 해결한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed. (FF-03), Code Complete 2 Ch.8·19 (가드레일·중첩 통제),
#   리팩터링 2판 Ch.6·11 (Extract Function·Replace Nested Conditional with Guard Clauses), 굳코드 배드코드 Ch.4 (Fail-Safe),
#   실용주의 프로그래머.
#   참고 표준: MITRE CWE-22 (Path Traversal), OWASP ASVS v5.0 V5.3.2, POSIX.1-2024, ISO/IEC 25010:2023.
# [동작] 대소문자 비구분 파일시스템(macOS APFS F_GETPATH + samefile + casefold)과 홈 상위 경로를 포함한
#   타겟 경계 충돌 검사, 수집 전 타겟 준비, 레거시 정리, 수집 후 선별 정리를 수행한다.
# [확인] test_central_docs_collector.py, test_mutation_quality.py (MT-3·EC-19),
#   test_resilience_quality.py (EC-04), test_security_round5.py (Round 5 APFS/홈 상위 회귀)로 검증한다.
# [한계] 디렉터리 정리 작업은 호출자가 ExclusiveFileLock을 획득한 상태에서 실행해야 동시 삭제 경합이 없다.
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import shutil
import sys
from pathlib import Path

from collector.config import (
    CATEGORY_META,
    MANAGED_ALL_DIRS,
    MANAGED_GLOBAL_OUTPUT_DIRS,
    MANAGED_OUTPUT_DIRS,
    MANAGED_REFERENCE_FILENAMES,
    MANAGED_ROOT_MARKDOWN_FILES,
)
from collector.path_security import scoped_write_security  # noqa: F401
from collector.paths import SIBLING_WORKSPACE_NAME
from collector.runtime import RuntimeContext
from collector.text_utils import is_safe_single_filename, normalize_unicode_nfc

_LEGACY_PROTECTED_NAMES: frozenset[str] = frozenset(
    {".git", ".gitignore", ".central-docs.lock", "LICENSE", "references"}
)
_BASE_PROTECTED_TOP: frozenset[str] = frozenset({
    ".git", ".gitignore", ".central-docs.lock", "LICENSE", "references",
    "INDEX.md", "MANIFEST.json", *MANAGED_ROOT_MARKDOWN_FILES,
    "by-repo", "prompt-hierarchy",
})


def _canonicalize_on_disk_path(path: Path) -> Path:
    """심링크를 해석하고 macOS(darwin)에서는 F_GETPATH로 실제 디스크 대소문자 경로를 복원한다."""
    resolved = path.resolve()
    if sys.platform != "darwin" or not hasattr(fcntl, "F_GETPATH"):
        return resolved
    missing_tail: list[str] = []
    probe = resolved
    while not probe.exists() and probe.parent != probe:
        missing_tail.append(probe.name)
        probe = probe.parent
    try:
        file_descriptor = os.open(str(probe), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            raw_path_bytes = fcntl.fcntl(file_descriptor, fcntl.F_GETPATH, b"\x00" * 1024)
        finally:
            os.close(file_descriptor)
        canonical_text = os.fsdecode(raw_path_bytes.split(b"\x00", 1)[0])
        canonical_base = Path(canonical_text) if canonical_text else probe
    except OSError:
        canonical_base = probe
    return canonical_base.joinpath(*reversed(missing_tail))


def _normalized_boundary_parts(path: Path) -> tuple[str, ...]:
    """macOS/Windows 대소문자 비구분 파일시스템을 반영한 NFC 정규화 경로 세그먼트 튜플을 반환한다."""
    fold_case = sys.platform in {"darwin", "win32"}
    if fold_case:
        return tuple(normalize_unicode_nfc(part).casefold() for part in path.parts)
    return tuple(normalize_unicode_nfc(part) for part in path.parts)


def _is_same_existing_inode(left_path: Path, right_path: Path) -> bool:
    """두 경로가 파일시스템상 동일 inode를 가리키는지 samefile()로 안전 검사한다."""
    with contextlib.suppress(OSError):
        return os.path.samefile(left_path, right_path)
    return False


def _paths_equivalent(left_path: Path, right_path: Path) -> bool:
    """대소문자 비구분 정규화 경로 비교 또는 samefile() 동일성 여부를 반환한다."""
    return _normalized_boundary_parts(left_path) == _normalized_boundary_parts(right_path) or _is_same_existing_inode(
        left_path, right_path
    )


def _is_same_or_descendant(candidate: Path, ancestor: Path) -> bool:
    """candidate가 ancestor와 동일하거나 하위 경로인지 정규화 비교 및 samefile()로 검사한다."""
    candidate_parts = _normalized_boundary_parts(candidate)
    ancestor_parts = _normalized_boundary_parts(ancestor)
    if len(candidate_parts) >= len(ancestor_parts) and candidate_parts[: len(ancestor_parts)] == ancestor_parts:
        return True
    if not ancestor.exists():
        return False
    probe = candidate
    while True:
        if probe.exists() and _is_same_existing_inode(probe, ancestor):
            return True
        if probe.parent == probe:
            return False
        probe = probe.parent


def _check_non_overlapping_boundary(resolved_target: Path, protected_root: Path, label: str) -> None:
    """타겟 폴더가 보호 대상 루트와 동일하거나 상위·하위 중첩 관계이면 ValueError를 발생시킨다."""
    if _paths_equivalent(resolved_target, protected_root):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')는 {label}('{protected_root}') 자체일 수 없습니다.")
    if _is_same_or_descendant(protected_root, resolved_target):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')가 {label}('{protected_root}')의 상위 폴더일 수 없습니다.")
    if _is_same_or_descendant(resolved_target, protected_root):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')는 {label}('{protected_root}') 내부에 위치할 수 없습니다.")


def _validate_global_ai_homes(resolved_target: Path, resolved_home: Path, effective_context: RuntimeContext) -> None:
    """글로벌 수집 활성 시 4대 AI 홈 디렉터리와 타겟 폴더의 중첩을 차단한다."""
    for ai_home in effective_context.global_ai_homes():
        try:
            resolved_ai_home = _canonicalize_on_disk_path(ai_home)
        except (OSError, RuntimeError):
            continue
        if not _paths_equivalent(resolved_ai_home, resolved_home):
            _check_non_overlapping_boundary(resolved_target, resolved_ai_home, "글로벌 AI 홈")


def validate_target_dir(  # ---- 1
    workspace_root: Path,
    target_dir: Path,
    include_global: bool = False,
    runtime_context: RuntimeContext | None = None,
) -> None:
    """타겟 디렉터리가 워크스페이스·홈(및 상위)·루트·형제 워크스페이스·글로벌 AI 홈과 충돌하지 않는지 검증한다 (EC-19)."""
    resolved_workspace = _canonicalize_on_disk_path(workspace_root)
    resolved_target = _canonicalize_on_disk_path(target_dir)
    effective_context = runtime_context or RuntimeContext()
    resolved_home = _canonicalize_on_disk_path(effective_context.home_dir)

    if (
        _paths_equivalent(resolved_target, resolved_workspace)
        or _paths_equivalent(resolved_target, resolved_home)
        or _paths_equivalent(resolved_target, Path("/"))
    ):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')는 워크스페이스나 홈/루트 디렉터리 자체일 수 없습니다.")
    if _is_same_or_descendant(resolved_home, resolved_target):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')가 홈 디렉터리('{resolved_home}')의 상위 폴더일 수 없습니다.")
    if _is_same_or_descendant(resolved_workspace, resolved_target):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')가 워크스페이스('{resolved_workspace}')의 상위 폴더일 수 없습니다.")
    if _is_same_or_descendant(resolved_target, resolved_workspace):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{resolved_target}')는 워크스페이스('{resolved_workspace}') 외부(형제 경로 등)에 위치해야 합니다.")

    with contextlib.suppress(OSError, RuntimeError):
        default_workspace = _canonicalize_on_disk_path(effective_context.default_workspace_dir)
        if _paths_equivalent(resolved_workspace, default_workspace):
            sibling_garden = _canonicalize_on_disk_path(resolved_workspace.parent / SIBLING_WORKSPACE_NAME)
            _check_non_overlapping_boundary(resolved_target, sibling_garden, f"형제 워크스페이스({SIBLING_WORKSPACE_NAME})")

    if include_global:
        _validate_global_ai_homes(resolved_target, resolved_home, effective_context)


def prepare_target_directory(target_dir: Path) -> None:
    """타겟 폴더를 생성하고 관리 디렉터리 자리의 깨진 심링크/파일을 정리한다."""
    target_dir.mkdir(parents=True, exist_ok=True)
    for managed_dir_name in MANAGED_ALL_DIRS:
        managed_dir_path = target_dir / managed_dir_name
        if managed_dir_path.is_symlink() or managed_dir_path.is_file():
            with contextlib.suppress(OSError):
                managed_dir_path.unlink()


def _remove_path_safely(path: Path) -> None:
    """파일·심볼릭 링크·디렉터리를 예외 억제 하에 제거한다."""
    with contextlib.suppress(OSError):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)


def _unlink_safe_manifest_item(target_dir: Path, resolved_target: Path, filename: str) -> None:  # ---- 2
    """MANIFEST.json의 flat_filename이 target_dir 직계 단일 파일명일 때만 안전하게 삭제한다 (EC-04)."""
    if not is_safe_single_filename(filename):
        return
    old_file = target_dir / filename
    with contextlib.suppress(OSError, RuntimeError):
        if old_file.parent.resolve() != resolved_target:
            return
        if old_file.is_symlink() or old_file.is_file():
            old_file.unlink()


def _purge_manifest_items(target_dir: Path, manifest_path: Path) -> bool:
    """MANIFEST.json에 기록된 이전 관리 평탄 파일을 안전 삭제한다. 처리 성공 시 True를 반환한다."""
    if not manifest_path.is_file():
        return False
    try:
        previous_manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return False
    if not isinstance(previous_manifest_data, dict):
        return False
    raw_items = previous_manifest_data.get("items", [])
    if not isinstance(raw_items, list):
        return False
    resolved_target = target_dir.resolve()
    for previous_item in raw_items:
        if isinstance(previous_item, dict):
            _unlink_safe_manifest_item(target_dir, resolved_target, str(previous_item.get("flat_filename") or ""))
    return True


def _purge_prefix_managed_files(target_dir: Path, prefixes: tuple[str, ...]) -> None:
    """MANIFEST가 없을 때 카테고리 접두사로 시작하는 루트 관리 파일을 정리한다."""
    for existing in list(target_dir.iterdir()):
        if (existing.is_symlink() or existing.is_file()) and existing.name.startswith(prefixes):
            with contextlib.suppress(OSError):
                existing.unlink()


def purge_legacy_managed_files(target_dir: Path, manifest_path: Path, clean_all: bool) -> None:
    """수집 전 레거시 전체 정리 모드: 관리 디렉터리·인덱스 및 이전 수집 파일을 Path Traversal 안전하게 정리한다."""
    for managed_dir in MANAGED_OUTPUT_DIRS:
        _remove_path_safely(target_dir / managed_dir)

    references_dir = target_dir / "references"
    if references_dir.is_dir() and not references_dir.is_symlink():
        for managed_reference_file in MANAGED_REFERENCE_FILENAMES:
            _remove_path_safely(references_dir / managed_reference_file)

    for managed_md_file in MANAGED_ROOT_MARKDOWN_FILES:
        _remove_path_safely(target_dir / managed_md_file)

    if clean_all:
        for existing in list(target_dir.iterdir()):
            if existing.name not in _LEGACY_PROTECTED_NAMES:
                _remove_path_safely(existing)
        return

    if not _purge_manifest_items(target_dir, manifest_path):
        _purge_prefix_managed_files(target_dir, tuple(f"{category_key}__" for category_key in CATEGORY_META))


def _build_protected_top_names(keep_top_names: set[str] | None, include_global: bool) -> set[str]:
    """수집 후 선별 정리에서 보존할 타겟 루트 최상위 이름 집합을 구성한다."""
    protected_top = set(_BASE_PROTECTED_TOP)
    if keep_top_names:
        protected_top |= {normalize_unicode_nfc(name) for name in keep_top_names}
    if include_global:
        protected_top |= set(MANAGED_GLOBAL_OUTPUT_DIRS)
    return protected_top


def _prune_single_root_entry(
    existing: Path,
    clean_all: bool,
    protected_top: set[str],
    active_flat_nfc: set[str],
    previous_flat_names_nfc: set[str],
    prefixes: tuple[str, ...],
) -> None:
    """타겟 루트의 단일 엔트리를 임시파일/clean_all/이전 관리파일 규칙에 따라 정리한다."""
    entry_name_nfc = normalize_unicode_nfc(existing.name)
    if existing.name.startswith(".cdc_tmp_") and existing.name.endswith(".tmp"):
        with contextlib.suppress(OSError):
            existing.unlink()
        return
    if clean_all:
        if entry_name_nfc not in protected_top and entry_name_nfc not in active_flat_nfc:
            _remove_path_safely(existing)
        return
    if entry_name_nfc in active_flat_nfc:
        return
    is_stale_managed = entry_name_nfc in previous_flat_names_nfc or entry_name_nfc.startswith(prefixes)
    if (existing.is_symlink() or existing.is_file()) and is_stale_managed:
        with contextlib.suppress(OSError):
            existing.unlink()


def prune_stale_root_artifacts(
    target_dir: Path,
    clean_all: bool,
    keep_flat_names: set[str],
    keep_top_names: set[str] | None = None,
    previous_managed_flat_names: set[str] | None = None,
    include_global: bool = True,
) -> None:
    """수집 완료 후 활성 산출물과 보호 항목을 제외한 비활성 잔여 파일 및 임시 파일을 선별 정리한다."""
    if not include_global:
        for global_output_dir in MANAGED_GLOBAL_OUTPUT_DIRS:
            _remove_path_safely(target_dir / global_output_dir)

    prefixes = tuple(f"{category_key}__" for category_key in CATEGORY_META)
    active_flat_nfc = {normalize_unicode_nfc(name) for name in keep_flat_names}
    previous_flat_names_nfc = {
        normalize_unicode_nfc(name)
        for name in (previous_managed_flat_names or set())
        if is_safe_single_filename(name)
    }
    protected_top = _build_protected_top_names(keep_top_names, include_global)

    for existing in list(target_dir.iterdir()):
        _prune_single_root_entry(
            existing, clean_all, protected_top, active_flat_nfc, previous_flat_names_nfc, prefixes
        )


def clean_previous_managed_files(
    target_dir: Path,
    manifest_path: Path,
    clean_all: bool,
    keep_flat_names: set[str] | None = None,
    keep_top_names: set[str] | None = None,
    prev_managed_flat_names: set[str] | None = None,
    include_global: bool = True,
) -> None:
    """기존 호환 래퍼: keep_flat_names 유무에 따라 레거시 전체 정리 또는 수집 후 선별 정리에 위임한다."""
    if keep_flat_names is None:
        purge_legacy_managed_files(target_dir, manifest_path, clean_all)
        return
    prune_stale_root_artifacts(
        target_dir=target_dir,
        clean_all=clean_all,
        keep_flat_names=keep_flat_names,
        keep_top_names=keep_top_names,
        previous_managed_flat_names=prev_managed_flat_names,
        include_global=include_global,
    )


# ======== 노트 ========
# 1 확장 타겟 안전 가드레일 (macOS APFS 대소문자 비구분·홈 상위 경로 차단)
#   설명: macOS Path.resolve()는 비정규 대소문자를 보존해 HOME/GITHUBS/.CLAUDE 우회가 가능했다.
#     F_GETPATH·casefold·samefile 삼중 비교와 홈 상위 폴더 무조건 차단으로 --clean-all 삭제 사고를 봉쇄한다.
#   관련: MITRE CWE-22, OWASP ASVS v5.0 V5.3.2, 굳코드 배드코드 Ch.4 (Fail-Safe), Code Complete 2 Ch.8
#   개념: 방어적 가드레일, 대소문자 비구분 경계 검증, 경계 중첩 차단
# 2 MANIFEST flat_filename Path Traversal 차단
#   설명: is_safe_single_filename()과 parent.resolve() == target_dir.resolve() 이중 검증으로
#     조작된 MANIFEST.json이 target_dir 외부 파일을 삭제하지 못하게 봉쇄한다(EC-04).
#   관련: CWE-22, Code Complete 2 Ch.8
#   개념: Path Traversal 방어, 이중 경계 검증
