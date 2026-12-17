# ---
# title: collector/trajectory_extractors.py
# description: L4 실행 궤적 통합 파사드(Antigravity + Claude 추출 조합, Append-only JSONL 로더 및 합집합 병합) (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 도구별 L4 궤적 파서(Antigravity, Claude)와 직전 아카이브 승계 로더·합집합 병합기(EC-12)를
#   단일 조정 모듈로 연결하고 _load_single_trajectory_jsonl의 CC=15를 헬퍼 분해로 <=8로 낮추며,
#   외부 JSONL에서 유입되는 비표준 role('thought'/'system' 등)을 경계에서 허용 집합으로 정규화·검증한다.
#   참고 도서: 리팩터링 2판 Ch.3·6 (중복 제거·Extract Function), 데이터 중심 어플리케이션 설계 Ch.1 (Append-only 신뢰성),
#   소프트웨어 아키텍처 The Hard Parts (컴포넌트 결합도 통제), 레거시코드활용전략 (경계 입력 검증).
#   참고 표준: ISO/IEC/IEEE 29119-4:2021 (Equivalence & Invalid-Input Partitioning), ISTQB CTFL v4.0.1.
# [동작] trajectories/data/*.jsonl 기존 이벤트를 허용 role 정규화 검증 후 안전 로드하고,
#   Antigravity·Claude 라이브 궤적을 수집해 merge_trajectory_sessions로 길이 무관 합집합 병합을 수행한다.
# [확인] test_central_docs_collector.py, test_behavioral_quality.py (ST-2 EC-12 컴팩션 보존),
#   test_advanced_quality.py (NaN/Inf 궤적·피트니스), test_unit_writers_ops_and_facade.py로 검증한다.
# [한계] 실제 마크다운/JSONL 아카이브 쓰기는 collector/writers/trajectories.py가 담당한다.
from __future__ import annotations

import contextlib
import math
from pathlib import Path

from collector.dedup import merge_trajectory_sessions
from collector.io_adapters import iter_jsonl_dicts
from collector.models import RedactionContext, TrajectoryEvent
from collector.path_security import is_safe_non_symlink_scoped_file, sorted_glob
from collector.runtime import RuntimeContext
from collector.text_utils import normalize_unicode_nfc, strip_nul_bytes
from collector.trajectory_antigravity import extract_antigravity_trajectories
from collector.trajectory_claude import extract_claude_trajectories

_ALLOWED_TRAJECTORY_ROLES: frozenset[str] = frozenset({"user", "assistant", "tool_call", "tool_result"})


def _nfc_value(record_dict: dict[str, object], key: str, default: str) -> str:
    """JSONL 딕셔너리에서 문자열 값을 추출해 NFC 정규화한다."""
    raw_value = record_dict.get(key)
    return normalize_unicode_nfc(default if raw_value is None or raw_value == "" else str(raw_value))


def _coerce_finite_step_index(raw_step: object) -> int:
    """외부 JSONL의 step_index를 유한 정수(bool·NaN·Inf·비수치 시 0)로 안전 변환한다."""
    if isinstance(raw_step, bool) or raw_step is None or raw_step == "":
        return 0
    if isinstance(raw_step, float) and not math.isfinite(raw_step):
        return 0
    if isinstance(raw_step, (int, float, str)):
        try:
            return int(raw_step)
        except (ValueError, OverflowError):
            return 0
    return 0


def _parse_trajectory_event_dict(record_dict: dict[str, object], jsonl_path: Path) -> TrajectoryEvent | None:  # ---- 1
    """단일 JSONL 딕셔너리를 허용 role 정규화 검증 후 유효한 TrajectoryEvent로 변환한다."""
    role = _nfc_value(record_dict, "role", "").strip().lower()
    content = _nfc_value(record_dict, "content", "")
    if role not in _ALLOWED_TRAJECTORY_ROLES or not content:
        return None
    raw_sort_ts = float(record_dict.get("sort_ts") or 0.0)
    step_index = _coerce_finite_step_index(record_dict.get("step_index"))
    return TrajectoryEvent(
        session_id=_nfc_value(record_dict, "session_id", jsonl_path.stem),
        step_index=step_index,
        timestamp_iso=_nfc_value(record_dict, "timestamp_iso", "unknown"),
        sort_ts=raw_sort_ts if math.isfinite(raw_sort_ts) else 0.0,
        tool=_nfc_value(record_dict, "tool", "Unknown"),
        project=_nfc_value(record_dict, "project", "unknown"),
        role=role,
        tool_name=_nfc_value(record_dict, "tool_name", ""),
        content=content,
        source_path=strip_nul_bytes(_nfc_value(record_dict, "source_path", str(jsonl_path))),
    )


def _load_single_trajectory_jsonl(jsonl_path: Path) -> list[TrajectoryEvent]:
    """단일 trajectories/data/*.jsonl 파일에서 O_NOFOLLOW로 유효한 이벤트 목록을 읽는다."""
    events: list[TrajectoryEvent] = []
    for record_dict in iter_jsonl_dicts(jsonl_path, errors="ignore", nofollow=True):
        with contextlib.suppress(ValueError, TypeError, OverflowError):
            parsed = _parse_trajectory_event_dict(record_dict, jsonl_path)
            if parsed is not None:
                events.append(parsed)
    return events


def load_existing_trajectory_events(data_dir: Path) -> dict[str, list[TrajectoryEvent]]:
    """직전 trajectories/data/*.jsonl을 심링크/*.bak 차단·O_NOFOLLOW로 로드해 Append-only 승계한다."""
    sessions: dict[str, list[TrajectoryEvent]] = {}
    if data_dir.is_symlink() or not data_dir.is_dir():
        return sessions
    for jsonl_path in sorted_glob(data_dir, "*.jsonl"):
        if not is_safe_non_symlink_scoped_file(jsonl_path, data_dir):
            continue
        events = _load_single_trajectory_jsonl(jsonl_path)
        if events:
            sessions[events[0].session_id] = events
    return sessions


def extract_all_trajectory_events(  # ---- 2
    existing_sessions: dict[str, list[TrajectoryEvent]] | None = None,
    runtime_context: RuntimeContext | None = None,
    redaction_context: RedactionContext | None = None,
) -> dict[str, list[TrajectoryEvent]]:
    """Antigravity·Claude 주 세션 L4 실행 궤적을 추출해 기존 아카이브와 항상 합집합 병합한다."""
    effective_context = runtime_context or RuntimeContext()
    live_sessions = extract_antigravity_trajectories(effective_context, redaction_context=redaction_context)
    live_sessions.update(extract_claude_trajectories(effective_context, redaction_context=redaction_context))
    return merge_trajectory_sessions(live_sessions, existing_sessions)


# ======== 노트 ========
# 1 외부 JSONL role 허용 집합 정규화 검증
#   설명: trajectories/data/*.jsonl에서 비표준 role('thought', 'system' 등)이 유입되어
#     하위 렌더러 계약을 깨뜨리지 않도록 입력 경계에서 소문자 정규화 후 4대 표준 role만 수락한다.
#   관련: ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1, 레거시코드활용전략
#   개념: 경계 입력 검증(Invalid-Input Partitioning), 화이트리스트 정규화
# 2 L4 궤적 항상-합집합 병합 위임
#   설명: 기존 extract_all_trajectory_events와 collect_all 두 곳에 복제된 len(old_evs) > len(live_evs) 결함(EC-12)을
#     제거하고 collector/dedup.py의 merge_trajectory_sessions 단일 함수로 통합했다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.1, 리팩터링 2판 Ch.3
#   개념: 단일 진실 공급원(SSOT), 합집합 병합
