# ---
# title: collector/writers/manifest.py
# description: 결정적 MANIFEST.json 코어 조립 및 변경 시 원자 갱신 라이터 (L3 Writer)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 build_manifest_core의 중첩 익명 튜플(aux_meta)과 CC=14 복잡도를
#   명명 Parameter Object(ManifestInput)와 단일 패스 카운터 헬퍼로 교체해 결합도와 복잡도를 낮춘다.
#   참고 도서: 리팩터링 2판 Ch.6 (Introduce Parameter Object·Extract Function),
#   소프트웨어 아키텍처 The Hard Parts (Connascence of Position 축소), 오브젝트 Ch.3.
#   참고 표준: RFC 8259 (JSON), POSIX.1-2024 rename(2), ISO/IEC 25010:2023.
# [동작] 타임스탬프·경고 필드를 제외한 결정적 manifest_core 딕셔너리를 조립하고,
#   이전 스냅샷과 실질 내용이 달라졌을 때만 MANIFEST.json을 원자적으로 갱신한다.
# [확인] test_central_docs_collector.py (idempotency/zero-churn), test_advanced_quality.py로 검증한다.
# [한계] 이전 MANIFEST.json이 손상되었거나 심링크이면 기존 내용을 비교하지 않고 새 JSON으로 교체한다.
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from collector.config import CATEGORY_META, DECISION_DIGEST_SUBCATS
from collector.filesystem import write_text_atomic_if_changed
from collector.hierarchy_specs import HIERARCHY_LAYER_META
from collector.models import CollectedItem, ManifestInput, RedactionContext
from collector.path_security import scoped_write_security
from collector.redaction import sanitize_public_text
from collector.runtime import RuntimeContext


def _count_by_keys(items: list[CollectedItem], keys: tuple[str, ...], attr_name: str) -> dict[str, int]:
    """수집 항목의 지정 속성별 개수를 단일 패스로 집계한다."""
    counts = {key: 0 for key in keys}
    for item in items:
        item_key = getattr(item, attr_name)
        if item_key in counts:
            counts[item_key] += 1
    return counts


def _format_manifest_path(path: Path, redaction: RedactionContext, home_dir: Path) -> str:
    """정화 활성 여부에 따라 워크스페이스·타겟 경로를 계정명·커스텀 PII 마스킹 또는 원문 문자열로 반환한다."""
    if not redaction.enabled:
        return str(path)
    return sanitize_public_text(str(path), custom_rules=redaction.custom_rules, stats=None, home_dir=home_dir)


def build_manifest_core(  # ---- 1
    manifest_input: ManifestInput,
    redaction: RedactionContext,
    runtime_context: RuntimeContext,
) -> dict[str, object]:
    """타임스탬프·경고 필드를 제외한 결정적 MANIFEST 본문을 조립한다."""
    home_dir = runtime_context.home_dir
    items = manifest_input.collected_items
    trajectory_stats = manifest_input.trajectory_stats
    return {
        "workspace_root": _format_manifest_path(manifest_input.workspace_root, redaction, home_dir),
        "target_dir": _format_manifest_path(manifest_input.target_dir, redaction, home_dir),
        "total_count": len(items),
        "decision_digest_count": sum(1 for item in items if item.subcategory in DECISION_DIGEST_SUBCATS),
        "extracted_prompt_count": len(manifest_input.prompt_records),
        "preserved_prompt_count": manifest_input.preserved_prompt_count,
        "trajectory_session_count": trajectory_stats.session_count,
        "trajectory_event_count": trajectory_stats.event_count,
        "git_commit_count": sum(len(entries) for entries in manifest_input.commits_by_repo.values()),
        "redaction_stats": redaction.stats if redaction.enabled else {},
        "counts_by_category": _count_by_keys(items, tuple(CATEGORY_META.keys()), "category"),
        "counts_by_hierarchy": _count_by_keys(items, tuple(HIERARCHY_LAYER_META.keys()), "hierarchy_layer"),
        "items": [asdict(item) for item in items],
    }


def write_manifest_if_changed(
    manifest_path: Path,
    manifest_core: dict[str, object],
    audit_warnings: list[str],
    previous_manifest: dict[str, object] | None,
    runtime_context: RuntimeContext,
) -> None:
    """실질 변경이 있을 때만 MANIFEST.json을 원자적으로 갱신해 zero-churn 멱등성을 지킨다."""
    manifest_data: dict[str, object] = {
        "generated_at": runtime_context.current_iso_timestamp(),
        **manifest_core,
        "audit_warnings": audit_warnings,
    }
    previous_without_timestamp = (
        {key: value for key, value in previous_manifest.items() if key != "generated_at"}
        if previous_manifest is not None
        else None
    )
    new_without_timestamp = {key: value for key, value in manifest_data.items() if key != "generated_at"}
    if previous_without_timestamp == new_without_timestamp and manifest_path.is_file() and not manifest_path.is_symlink():
        return
    with scoped_write_security(target_root=manifest_path.parent):
        write_text_atomic_if_changed(manifest_path, json.dumps(manifest_data, ensure_ascii=False, indent=2))


# ======== 노트 ========
# 1 결정적 매니페스트 코어 분리
#   설명: generated_at과 audit_warnings를 제외한 코어 딕셔너리를 먼저 비교해
#     실질 변경이 없는 재실행 시 MANIFEST.json mtime 갱신(불필요한 churn)을 방지한다.
#   관련: 리팩터링 2판 Ch.6 (Split Phase), 데이터 중심 어플리케이션 설계 (멱등성)
#   개념: Split Phase, 바이트 멱등성(Zero-Churn)
