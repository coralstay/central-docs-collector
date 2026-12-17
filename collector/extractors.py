# ---
# title: collector/extractors.py
# description: 프롬프트·L4 실행 궤적·Git 커밋 이력 추출기 통합 재노출 파사드 (L3 Adapter Facade)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 3개 L3 추출기 모듈(prompt_extractors, trajectory_extractors, git_extractor)을
#   단일 네임스페이스로 묶어 상위 파이프라인(pipeline.py)의 내부 팬아웃(Ce <= 12)을 통제한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (컴포넌트 결합도·Ce 상한),
#   클린 소프트웨어 (REP·CCP), 리팩터링 2판 (Extract Module).
# [동작] 프롬프트·궤적·Git 커밋 추출기 및 Append-only JSONL 로더 공개 함수를 재노출한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (FF-06 팬아웃 피트니스)로 검증한다.
# [한계] 파사드 재노출 전용이며 추출 구현은 각 전담 모듈에 위치한다.
from __future__ import annotations

from collector.git_extractor import extract_git_commit_logs
from collector.prompt_extractors import (
    extract_all_prompt_records,
    extract_codex_text,
    extract_user_text_from_claude_message,
    load_existing_prompt_records,
)
from collector.trajectory_extractors import (
    extract_all_trajectory_events,
    load_existing_trajectory_events,
)

__all__ = [
    "extract_all_prompt_records",
    "extract_all_trajectory_events",
    "extract_codex_text",
    "extract_git_commit_logs",
    "extract_user_text_from_claude_message",
    "load_existing_prompt_records",
    "load_existing_trajectory_events",
]
