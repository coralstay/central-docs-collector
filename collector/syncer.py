# ---
# title: collector/syncer.py
# description: 워크스페이스·글로벌 ScanCandidate 동기화 (REPO_ROOT 정화 우회 차단·위치기반 스캔 훅·SyncSession) (L4 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 syncer.py는 6-튜플 후보 매직 인덱싱(item[4], item[5], item[0]), 익명 튜플(sync_dirs·tracking_sets),
#   subcategory=='collector-script' 기반 정화 우회 취약점(CWE-200), scan_workspace_override 키워드 호출 TypeError
#   결함을 안고 있었다. ScanCandidate·_SyncSession 도입, REPO_ROOT 정체성 기반 정화 우회 엄격 게이팅,
#   위치 인자 훅 호출로 일괄 해소한다.
#   참고 도서: 리팩터링 2판 Ch.6 (Split Phase·Introduce Parameter Object), 소프트웨어 아키텍처 The Hard Parts,
#   만들면서 배우는 클린아키텍처 (경계 신뢰성), Code Complete 2 Ch.8, 실용주의 프로그래머.
#   참고 표준: Apple APFS Case-Insensitive, POSIX O_NOFOLLOW, MITRE CWE-200, NIST SP 800-218 SSDF PW.4.
# [동작] ScanCandidate를 결정적 순으로 정렬하고 casefold 해시 충돌 해소, O_NOFOLLOW 읽기,
#   is_collector_self_path(resolved) 엄격 게이팅 공개 정화/복사를 거쳐 CollectedItem 리스트를 반환한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (정화 우회 차단·override 위치 람다),
#   test_resilience_quality.py (EC-06·CC-2)로 검증한다.
# [한계] 평탄 파일 동기화만 수행하며 잔여 파일 정리 및 인덱스 생성은 CollectCommand가 이어받는다.
from __future__ import annotations

import contextlib
import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from collector import domain
from collector.filesystem import (
    compute_sha256,
    copy_file_atomic_if_changed,
    sanitize_collected_file,
)
from collector.models import (
    CollectedItem,
    CollectOptions,
    RedactionContext,
    ScanCandidate,
)
from collector.path_security import (
    is_collector_self_path,
    is_secret_or_blocked_with_symlink,
)
from collector.runtime import RuntimeContext, resolve_workspace_scan_roots
from collector.scanners import scan_global_ai_dirs, scan_workspace

UTC = timezone.utc


@dataclass
class _SyncSession:
    """평탄 파일 동기화 루프의 경로 경계 및 중복/충돌 추적 상태 Parameter Object."""

    target_dir: Path
    allowed_workspace_roots: tuple[Path, ...]
    allowed_roots_by_scope: dict[str, tuple[Path, ...]] = field(default_factory=dict)
    seen_sources: set[Path] = field(default_factory=set)
    used_flat_names_folded: set[str] = field(default_factory=set)


def resolve_unique_flat_filename(  # ---- 1
    base_flat_name: str,
    origin_scope: str,
    safe_display_relative_path: str,
    resolved_name: str,
    used_flat_names_folded: set[str],
) -> str:
    """macOS APFS 대소문자 비구분 충돌(EC-06)을 포함한 평탄 파일명 충돌을 결정적 해시로 해소한다."""
    candidate_name = base_flat_name
    if domain.text_utils.normalize_unicode_nfc(candidate_name).casefold() not in used_flat_names_folded:
        return candidate_name

    file_extension = Path(candidate_name).suffix
    stem = candidate_name[: len(candidate_name) - len(file_extension)] if file_extension else candidate_name
    max_extension_bytes = max(0, domain.config.MAX_FLAT_FILENAME_BYTES - 24)
    safe_extension = file_extension if len(file_extension.encode()) <= max_extension_bytes else ""
    attempt = 0
    while domain.text_utils.normalize_unicode_nfc(candidate_name).casefold() in used_flat_names_folded:
        hash_input = (
            f"{origin_scope}:{safe_display_relative_path}"
            if attempt == 0
            else f"{origin_scope}:{safe_display_relative_path}:{resolved_name}:{attempt}"
        )
        short_hash = hashlib.sha1(hash_input.encode()).hexdigest()[:6]
        suffix = f"__{short_hash}{safe_extension}"
        max_stem_bytes = max(0, domain.config.MAX_FLAT_FILENAME_BYTES - len(suffix.encode()))
        safe_stem = stem.encode()[:max_stem_bytes].decode("utf-8", errors="ignore").rstrip("_- ")
        candidate_name = f"{safe_stem}{suffix}"
        attempt += 1
    return candidate_name


def is_same_target_file(resolved_source: Path, dest_path: Path) -> bool:  # ---- 2
    """dest_path가 심볼릭 링크이면 resolve() 순환 RuntimeError(Py3.9 EC-15) 없이 False를 반환한다."""
    if dest_path.is_symlink():
        return False
    try:
        return resolved_source == dest_path.resolve()
    except (OSError, RuntimeError):
        return False


def _resolve_allowed_workspace_roots(workspace_root: Path, runtime_context: RuntimeContext) -> tuple[Path, ...]:
    """워크스페이스와 허용 형제 스캔 루트(github-gardenning)의 resolved 경로 튜플을 반환한다."""
    allowed_roots: list[Path] = []
    for scan_root, _ in resolve_workspace_scan_roots(workspace_root, runtime_context):
        with contextlib.suppress(OSError, RuntimeError):
            resolved_root = scan_root.resolve()
            if resolved_root not in allowed_roots:
                allowed_roots.append(resolved_root)
    if not allowed_roots:
        allowed_roots.append(workspace_root.resolve())
    return tuple(allowed_roots)


def _build_allowed_roots_by_scope(
    allowed_workspace_roots: tuple[Path, ...],
    runtime_context: RuntimeContext,
) -> dict[str, tuple[Path, ...]]:
    """origin_scope별 허용 루트 경계 맵을 구성한다(4대 글로벌 AI 홈 포함)."""
    scope_homes = (
        ("global-claude", runtime_context.claude_home),
        ("global-antigravity", runtime_context.gemini_home),
        ("global-codex", runtime_context.codex_home),
        ("global-cursor", runtime_context.cursor_home),
    )
    allowed_map: dict[str, tuple[Path, ...]] = {"workspace": allowed_workspace_roots}
    for scope_name, home_path in scope_homes:
        with contextlib.suppress(OSError, RuntimeError):
            allowed_map[scope_name] = (home_path.resolve(),)
    return allowed_map


def _resolve_safe_source(  # ---- 3
    source_path: Path,
    origin_scope: str,
    allowed_workspace_roots: tuple[Path, ...],
    seen_sources: set[Path],
    allowed_roots_by_scope: Mapping[str, tuple[Path, ...]] | None = None,
) -> tuple[Path, Path, bool, os.stat_result] | None:
    """TOCTOU 심링크 스왑과 워크스페이스/글로벌 AI 홈 경계 탈출을 전 스코프에서 차단한다."""
    if is_secret_or_blocked_with_symlink(source_path):
        return None
    scope_roots = (
        allowed_roots_by_scope.get(origin_scope, ())
        if allowed_roots_by_scope is not None
        else allowed_workspace_roots
    )
    if not scope_roots:
        return None
    try:
        was_symlink = source_path.is_symlink()
        resolved = source_path.resolve()
        if domain.redaction.is_secret_or_blocked_path(resolved):
            return None
        if not any(resolved.is_relative_to(allowed_root) for allowed_root in scope_roots):
            return None
        if resolved in seen_sources or not resolved.is_file():
            return None
        source_stat = resolved.stat()
    except (OSError, RuntimeError):
        return None
    if source_stat.st_size == 0:
        return None
    read_target = source_path if not was_symlink else resolved
    return resolved, read_target, True, source_stat


def _write_synced_destination(
    resolved: Path,
    read_target: Path,
    destination_path: Path,
    nofollow_source: bool,
    redaction: RedactionContext,
    home_dir: Path,
) -> tuple[os.stat_result, str] | None:
    """단일 원본 파일을 정화 또는 원자 복사한 뒤 사본 stat과 SHA-256을 반환한다."""
    try:
        if not is_same_target_file(resolved, destination_path):
            if redaction.enabled:
                sanitize_collected_file(
                    read_target, destination_path, custom_rules=redaction.custom_rules, stats=redaction.stats,
                    is_self_script=is_collector_self_path(resolved), nofollow_source=nofollow_source,
                    home_dir=home_dir,
                )
            else:
                copy_file_atomic_if_changed(read_target, destination_path, nofollow_source=nofollow_source)
        return destination_path.stat(), compute_sha256(destination_path)
    except (OSError, RuntimeError):
        return None


def _sanitize_metadata_label(text: str, redaction: RedactionContext, home_dir: Path) -> str:
    """공개 정화 활성 시 경로·파일명·프로젝트 메타데이터에서 계정명·시크릿·커스텀 PII를 제거한다."""
    normalized = domain.text_utils.normalize_unicode_nfc(text)
    if not redaction.enabled:
        return normalized
    return domain.redaction.sanitize_public_text(
        normalized, custom_rules=redaction.custom_rules, stats=None, home_dir=home_dir
    )


def _sync_single_candidate(
    session: _SyncSession,
    candidate: ScanCandidate,
    redaction: RedactionContext,
    runtime_context: RuntimeContext,
) -> CollectedItem | None:
    """단일 ScanCandidate 파일을 TOCTOU·심링크·APFS 충돌 안전하게 평탄 사본으로 동기화한다."""
    safe_source = _resolve_safe_source(
        candidate.source_path, candidate.origin_scope, session.allowed_workspace_roots,
        session.seen_sources, allowed_roots_by_scope=session.allowed_roots_by_scope or None,
    )
    if safe_source is None:
        return None
    resolved, read_target, nofollow_source, source_stat = safe_source

    home_dir = runtime_context.home_dir
    masker = (lambda text: _sanitize_metadata_label(text, redaction, home_dir)) if redaction.enabled else None
    safe_display_relative_path = _sanitize_metadata_label(candidate.display_rel_path, redaction, home_dir)
    base_flat_name = domain.text_utils.build_flat_filename(
        candidate.category, candidate.origin_scope, safe_display_relative_path, username_masker=masker
    )
    flat_name = resolve_unique_flat_filename(
        base_flat_name, candidate.origin_scope, safe_display_relative_path, resolved.name, session.used_flat_names_folded
    )
    if not domain.text_utils.is_safe_single_filename(flat_name):
        return None
    written = _write_synced_destination(
        resolved, read_target, session.target_dir / flat_name, nofollow_source, redaction, home_dir
    )
    if written is None:
        return None
    dest_stat, dest_sha = written

    session.seen_sources.add(resolved)
    session.used_flat_names_folded.add(domain.text_utils.normalize_unicode_nfc(flat_name).casefold())
    safe_source_path_str = _sanitize_metadata_label(str(resolved), redaction, home_dir)
    safe_project_name = _sanitize_metadata_label(candidate.project, redaction, home_dir)
    modified_at = datetime.fromtimestamp(source_stat.st_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M")
    hierarchy_layer = domain.classifier.classify_hierarchy_layer(
        candidate.category, candidate.subcategory, safe_display_relative_path
    )
    return CollectedItem(
        category=candidate.category, subcategory=candidate.subcategory, project=safe_project_name,
        origin_scope=candidate.origin_scope, source_path=safe_source_path_str,
        display_rel_path=safe_display_relative_path, flat_filename=flat_name,
        extension=resolved.suffix.lower(), size_bytes=dest_stat.st_size,
        modified_at=modified_at, sha256=dest_sha, hierarchy_layer=hierarchy_layer,
    )


def scan_and_sync_flat_items(
    workspace_root: Path,
    target_dir: Path,
    options: CollectOptions,
    redaction: RedactionContext,
    runtime_context: RuntimeContext,
    walk_warnings: list[str],
) -> tuple[list[CollectedItem], set[Path]]:
    """워크스페이스·글로벌 후보를 스캔해 target_dir에 평탄 사본을 원자적으로 동기화한다."""
    if runtime_context.scan_workspace_override is not None:
        raw_override = runtime_context.scan_workspace_override(workspace_root, options.include_tasks)
        candidates = [ScanCandidate.coerce(entry) for entry in raw_override]
    else:
        candidates = scan_workspace(
            workspace_root, include_tasks=options.include_tasks,
            runtime_context=runtime_context, walk_warnings=walk_warnings,
        )
    if options.include_global:
        candidates.extend(scan_global_ai_dirs(runtime_context=runtime_context))
    candidates.sort(
        key=lambda item: (
            item.origin_scope,
            domain.text_utils.normalize_unicode_nfc(item.display_rel_path),
            domain.text_utils.normalize_unicode_nfc(str(item.source_path)),
        )
    )

    allowed_workspace_roots = _resolve_allowed_workspace_roots(workspace_root, runtime_context)
    session = _SyncSession(
        target_dir=target_dir,
        allowed_workspace_roots=allowed_workspace_roots,
        allowed_roots_by_scope=_build_allowed_roots_by_scope(allowed_workspace_roots, runtime_context),
    )
    collected_items: list[CollectedItem] = []
    for candidate in candidates:
        synced_item = _sync_single_candidate(session, candidate, redaction, runtime_context)
        if synced_item is not None:
            collected_items.append(synced_item)
    return collected_items, session.seen_sources


def sort_and_finalize_items(collected_items: list[CollectedItem]) -> None:
    """누락된 계층(hierarchy_layer)을 채우고 카테고리·프로젝트·경로·파일명 결정적 순으로 정렬한다."""
    for item in collected_items:
        if not item.hierarchy_layer:
            item.hierarchy_layer = domain.classifier.classify_hierarchy_layer(
                item.category, item.subcategory, item.display_rel_path
            )
    category_order = {
        category_key: category_index
        for category_index, category_key in enumerate(domain.config.CATEGORY_META.keys())
    }
    collected_items.sort(
        key=lambda item: (
            category_order.get(item.category, 99),
            item.project,
            item.display_rel_path,
            item.flat_filename,
        )
    )


# ======== 노트 ========
# 1 APFS 대소문자 비구분 파일명 충돌 방지
#   설명: macOS 기본 APFS에서 'Doc.md'와 'doc.md'가 동일 inode를 덮어쓰는 문제(EC-06)를
#     casefold() 기반 used_flat_names_folded 집합으로 OS 무관하게 차단한다.
#   관련: Code Complete 2 Ch.8, Apple APFS 명세
#   개념: 대소문자 비구분 충돌 해소, 결정적 해시
# 2 Python 3.9 순환 심링크 RuntimeError 방어
#   설명: Python 3.9에서 dest_path.resolve()는 순환 심링크에 RuntimeError를 발생시킨다(EC-15).
#   관련: Efficient Linux at the Command Line, Python 3.9 pathlib 동작
#   개념: 순환 심링크 방어, Python 3.9 호환성
# 3 TOCTOU 심링크 스왑 및 정화 우회 이중 차단
#   설명: O_NOFOLLOW 열기 + 워크스페이스 경계 검증(CC-2)과 함께 is_self_script를 오직
#     is_collector_self_path(resolved)로만 결정해 외부 저장소 파일의 정화 우회를 원천 차단한다(CWE-200).
#   관련: POSIX.1-2024 O_NOFOLLOW, MITRE CWE-200, NIST SP 800-218 SSDF PW.4
#   개념: TOCTOU 방어, 최소 권한 정화 예외
