# ---
# title: collector/writers/__init__.py
# description: central-docs-collector L3 아카이브·인덱스·감사 라이터 서브패키지 공개 API 재노출
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 2,000줄 이상의 렌더링 로직을 책임별 9개 라이터 모듈로 분리하되,
#   상위 파이프라인(L4)의 내부 임포트 팬아웃(Ce)을 최소화하기 위해 단일 패키지 네임스페이스로 재노출한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (컴포넌트 결합도·팬아웃 통제),
#   클린 소프트웨어 (REP·CCP), 리팩터링 2판 (Extract Module).
# [동작] audit, by_repo, hierarchy, index, manifest, prompts, prompts_showcase, references, trajectories
#   9개 라이터의 공개 함수를 재노출한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (DAG·팬아웃 피트니스)로 검증한다.
# [한계] 비즈니스 로직은 포함하지 않으며 재노출 파사드 역할만 수행한다.
"""central-docs-collector L3 아카이브·인덱스·감사 라이터 공개 API 파사드."""
from __future__ import annotations

from collector.writers.audit import (
    evaluate_coverage_audit,
    write_coverage_audit_markdown,
)
from collector.writers.by_repo import write_by_repo_structure_and_decisions_index
from collector.writers.hierarchy import (
    write_prompt_hierarchy_directory,
    write_prompt_hierarchy_markdown,
)
from collector.writers.index import generate_index_markdown
from collector.writers.manifest import build_manifest_core, write_manifest_if_changed
from collector.writers.prompts import (
    write_codex_memories_goals_archive,
    write_extracted_prompt_archives,
)
from collector.writers.prompts_showcase import (
    write_chunked_tool_months,
    write_jsonl_records,
    write_public_prompts_showcase,
)
from collector.writers.references import write_references_directory
from collector.writers.trajectories import write_session_trajectory_archives

__all__ = [
    "build_manifest_core",
    "evaluate_coverage_audit",
    "generate_index_markdown",
    "write_by_repo_structure_and_decisions_index",
    "write_chunked_tool_months",
    "write_codex_memories_goals_archive",
    "write_coverage_audit_markdown",
    "write_extracted_prompt_archives",
    "write_jsonl_records",
    "write_manifest_if_changed",
    "write_prompt_hierarchy_directory",
    "write_prompt_hierarchy_markdown",
    "write_public_prompts_showcase",
    "write_references_directory",
    "write_session_trajectory_archives",
]
