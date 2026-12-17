# ---
# title: collector/adapters.py
# description: L2 인프라 및 L3 어댑터·라이터 모듈 묶음 파사드 (L5 진입점 결합도 Ce 통제용) (L3 Adapter Facade)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] L5 진입점 파사드(central-docs-collector.py)가 L2·L3 내부 모듈을 개별 임포트해 FF-06 팬아웃(Ce>12)과
#   총 임포트 수(>15)를 초과하던 문제를 응집된 어댑터 파사드로 해결한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (Afferent/Efferent Coupling Ca/Ce),
#   클린 소프트웨어 Ch.28 (CCP · REP), 리팩터링 2판 (Extract Module · Facade).
#   참고 표준: ISO/IEC 25010:2023 (Modularity), dev-toolchain decision-26.
# [동작] L2·L3 어댑터 모듈(env_paths, runtime, locking, path_security, io_adapters, filesystem,
#   scanners, extractors, ops, writers)과 레거시 직접 위임 심볼 테이블(LEGACY_ADAPTER_ALIASES)을 노출한다.
# [확인] test_advanced_quality.py 및 arch-fitness.py --strict로 검증한다.
# [한계] 파사드 재노출 전용이며 상세 어댑터 구현은 각 전담 모듈에 위치한다.
from __future__ import annotations

from collector import (
    env_paths,
    extractors,
    filesystem,
    io_adapters,
    locking,
    ops,
    path_security,
    runtime,
    scanners,
    writers,
)

LEGACY_ADAPTER_ALIASES: dict[str, object] = {
    "is_secret_or_blocked": path_security.is_secret_or_blocked_with_symlink,
    "_mask_home_username": env_paths.mask_home_username_with_host,
    "sanitize_public_text": env_paths.sanitize_public_text_with_host,
    "_sanitize_json_value": env_paths.sanitize_json_value_with_host,
    "_write_text_atomic_if_changed": filesystem.write_text_atomic_if_changed,
    "_copy_file_atomic_if_changed": filesystem.copy_file_atomic_if_changed,
    "_prune_stale_tree": filesystem.prune_stale_tree,
    "_link_or_copy": filesystem.atomic_hardlink_or_copy,
    "build_flat_filename": env_paths.build_flat_filename_with_host,
    "classify_workspace_file": scanners.classify_workspace_file,
    "_read_sqlite_readonly": io_adapters.read_sqlite_readonly,
    "_extract_codex_text": extractors.extract_codex_text,
    "_normalize_cursor_project_slug": env_paths.normalize_cursor_project_slug_with_host,
    "_normalize_project_label": env_paths.normalize_project_label_with_host,
    "load_existing_prompt_records": extractors.load_existing_prompt_records,
    "compute_sha256": filesystem.compute_sha256,
    "_to_file_uri": env_paths.to_masked_file_uri_with_host,
    "_write_jsonl_records": writers.write_jsonl_records,
    "load_existing_trajectory_events": extractors.load_existing_trajectory_events,
    "_resolve_repo_bucket": env_paths.resolve_repo_bucket_with_host,
    "send_macos_notification": ops.send_macos_notification,
}

__all__ = [
    "LEGACY_ADAPTER_ALIASES",
    "env_paths",
    "extractors",
    "filesystem",
    "io_adapters",
    "locking",
    "ops",
    "path_security",
    "runtime",
    "scanners",
    "writers",
]
