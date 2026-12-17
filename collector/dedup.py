# ---
# title: collector/dedup.py
# description: 프롬프트 결정적 O(K log K) 병합기 및 L4 궤적 항상-합집합 병합기 (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 코드의 궤적 컴팩션 데이터 유실(EC-12: len(old_evs) > len(live_evs) 조건 및 2중 복제),
#   sort_ts=0.0 및 비유한(NaN/Inf) 타임스탬프의 bisect 순서 훼손·중복 오탐(EC-25),
#   동일 반복 프롬프트 O(K^2) 탐색(EC-24)을 해결하고, 도구 포매터 책임을 trajectory_formatter.py로 분리해
#   중복 제거·병합 단일 책임(SRP)을 확립한다.
#   참고 도서: 데이터 중심 어플리케이션 설계 Ch.1·11 (신뢰성·스트림 시간창),
#   리팩터링 2판 Ch.3·7 (중복 제거·Extract Module), 클린 소프트웨어 Ch.8 (SRP),
#   Code Complete 2 Ch.7·8·25, 실용주의 프로그래머.
#   참고 표준: RFC 8259 §6 (JSON 비유한 숫자 금지), ISO/IEC 25010:2023 (Modularity).
# [동작] bisect 기반 O(K log K) 프롬프트 중복 제거·결정적 정렬과 무조건 합집합 L4 궤적 병합을 순수 함수로 수행한다.
# [확인] test_central_docs_collector.py, test_mutation_quality.py, test_behavioral_quality.py (ST-2 컴팩션 생존),
#   test_advanced_quality.py (NaN/Inf·sort_ts=0 회귀)로 검증한다.
# [한계] 파일 입출력, JSONL 직렬화, L4 도구 인자·출력 요약(trajectory_formatter.py)은 수행하지 않는다.
from __future__ import annotations

import bisect
import math

from collector.config import (
    INTERNAL_MESSAGE_PREFIXES,
    PURE_PASTED_PLACEHOLDER_RE,
    SYSTEM_INTERRUPT_MARKERS,
    TRIVIAL_CLI_COMMANDS,
)
from collector.models import PromptRecord, TrajectoryEvent
from collector.text_utils import normalize_unicode_nfc

_CHANNEL_PRIORITY: dict[str, int] = {
    "project-transcript": 0,
    "brain-transcript": 0,
    "codex-sqlite": 0,
    "codex-session": 0,
    "cursor-transcript": 0,
    "hook-session": 1,
    "history.jsonl": 2,
    "archive": 3,
}


def _has_timestamp_within_window(
    sorted_timestamps: list[float],
    target_timestamp: float,
    window_seconds: float,
) -> bool:
    """정렬된 타임스탬프 배열에서 target_timestamp로부터 window_seconds 이내 원소 존재 여부를 O(log K)로 검사한다."""
    if not sorted_timestamps:
        return False
    insert_index = bisect.bisect_left(sorted_timestamps, target_timestamp)
    if (
        insert_index < len(sorted_timestamps)
        and abs(sorted_timestamps[insert_index] - target_timestamp) <= window_seconds
    ):
        return True
    return insert_index > 0 and abs(target_timestamp - sorted_timestamps[insert_index - 1]) <= window_seconds


def _is_filtered_out_prompt(cleaned_text: str, project: str) -> bool:
    """시스템 내부 메시지·중단 마커·단순 CLI 명령·빈 붙여넣기·/tmp 워크스페이스 프롬프트를 걸러낸다."""
    if not cleaned_text or cleaned_text.startswith(INTERNAL_MESSAGE_PREFIXES):
        return True
    if cleaned_text in SYSTEM_INTERRUPT_MARKERS or cleaned_text.lower() in TRIVIAL_CLI_COMMANDS:
        return True
    if PURE_PASTED_PLACEHOLDER_RE.match(cleaned_text):
        return True
    return project.startswith(("/private/tmp/", "/tmp/"))


def _safe_finite_timestamp(raw_timestamp: float) -> float:
    """NaN/Infinity 등 비유한 타임스탬프를 0.0으로 정규화해 bisect·정렬 전순서 불변식을 지킨다."""
    is_valid_number = (
        isinstance(raw_timestamp, (int, float))
        and not isinstance(raw_timestamp, bool)
        and math.isfinite(raw_timestamp)
    )
    return float(raw_timestamp) if is_valid_number else 0.0


def _dedup_sort_key(entry: tuple[int, PromptRecord]) -> tuple[object, ...]:
    """전문 채널 우선 + 라이브 우선 + 시간순 결정적 사전 정렬 키 (EC-25 입력 순서 독립성 보장)."""
    source_priority, prompt_record = entry
    channel_priority = _CHANNEL_PRIORITY.get(prompt_record.channel, 2)
    return (
        channel_priority,
        source_priority,
        _safe_finite_timestamp(prompt_record.sort_ts),
        prompt_record.tool,
        prompt_record.session_id,
        prompt_record.channel,
        prompt_record.project,
        prompt_record.source_path,
        prompt_record.prompt_text,
    )


def _is_duplicate_in_window(
    channel_timestamps: dict[str, list[float]],
    channel: str,
    sort_timestamp: float,
) -> bool:
    """동일 채널 1초 이내, 타 채널 300초 이내 중복 여부를 O(log K)로 판정한다."""
    for previous_channel, previous_timestamps in channel_timestamps.items():
        window_seconds = 1.0 if previous_channel == channel else 300.0
        if _has_timestamp_within_window(previous_timestamps, sort_timestamp, window_seconds):
            return True
    return False


class _PromptDedupIndex:
    """프롬프트 중복 판정 상태(시간창·세션·sort_ts=0 인덱스)를 캡슐화하는 도메인 헬퍼."""

    def __init__(self) -> None:
        self._seen_by_text: dict[tuple[str, str], dict[str, list[float]]] = {}
        self._seen_zero_timestamps: set[tuple[str, str, str, str]] = set()
        self._session_timestamps: dict[tuple[str, str], list[float]] = {}

    def accept(self, prompt_record: PromptRecord) -> PromptRecord | None:
        """중복·필터 규칙을 통과하면 정규화된 PromptRecord를, 제외 대상이면 None을 반환한다."""
        cleaned_text = normalize_unicode_nfc(prompt_record.prompt_text.strip())
        if _is_filtered_out_prompt(cleaned_text, prompt_record.project):
            return None

        session_id = prompt_record.session_id or "-"
        normalized_text = " ".join(cleaned_text.split())
        sort_timestamp = _safe_finite_timestamp(prompt_record.sort_ts)

        if self._is_pasted_abbreviation(prompt_record, cleaned_text, session_id, sort_timestamp):
            return None
        if not self._register_if_unique(prompt_record, session_id, normalized_text, sort_timestamp):
            return None

        return PromptRecord(
            timestamp_iso=prompt_record.timestamp_iso,
            sort_ts=sort_timestamp,
            tool=prompt_record.tool,
            channel=prompt_record.channel,
            project=prompt_record.project,
            session_id=session_id,
            source_path=prompt_record.source_path,
            prompt_text=cleaned_text,
        )

    def _is_pasted_abbreviation(
        self,
        prompt_record: PromptRecord,
        cleaned_text: str,
        session_id: str,
        sort_timestamp: float,
    ) -> bool:
        """history.jsonl의 [Pasted text #] 축약본이 120초 이내 동일 세션 전문과 겹치는지 판정한다."""
        if prompt_record.channel != "history.jsonl" or "[Pasted text #" not in cleaned_text:
            return False
        if session_id == "-" or not math.isfinite(sort_timestamp) or sort_timestamp <= 0.0:
            return False
        existing_timestamps = self._session_timestamps.get((prompt_record.tool, session_id), [])
        return _has_timestamp_within_window(existing_timestamps, sort_timestamp, 120.0)

    def _register_if_unique(
        self,
        prompt_record: PromptRecord,
        session_id: str,
        normalized_text: str,
        sort_timestamp: float,
    ) -> bool:
        """고유 프롬프트이면 인덱스에 등록하고 True, 중복이면 False를 반환한다."""
        if not math.isfinite(sort_timestamp) or sort_timestamp <= 0.0:
            zero_key = (prompt_record.tool, session_id, prompt_record.channel, normalized_text)
            if zero_key in self._seen_zero_timestamps:
                return False
            self._seen_zero_timestamps.add(zero_key)
            return True

        channel_map = self._seen_by_text.setdefault((prompt_record.tool, normalized_text), {})
        if _is_duplicate_in_window(channel_map, prompt_record.channel, sort_timestamp):
            return False
        bisect.insort(channel_map.setdefault(prompt_record.channel, []), sort_timestamp)
        if session_id != "-":
            bisect.insort(self._session_timestamps.setdefault((prompt_record.tool, session_id), []), sort_timestamp)
        return True


def merge_and_deduplicate_prompt_records(  # ---- 1
    primary_records: list[PromptRecord],
    secondary_records: list[PromptRecord] | None = None,
) -> list[PromptRecord]:
    """라이브 및 승계 프롬프트 레코드를 필터링·시간창 중복 제거 후 결정적 순으로 병합한다."""
    tagged_inputs: list[tuple[int, PromptRecord]] = [(0, record) for record in primary_records]
    if secondary_records:
        tagged_inputs.extend((1, record) for record in secondary_records)
    tagged_inputs.sort(key=_dedup_sort_key)

    dedup_index = _PromptDedupIndex()
    merged: list[PromptRecord] = []
    for _, prompt_record in tagged_inputs:
        accepted = dedup_index.accept(prompt_record)
        if accepted is not None:
            merged.append(accepted)

    merged.sort(
        key=lambda record: (
            record.sort_ts,
            record.tool,
            record.session_id,
            record.channel,
            record.project,
            record.source_path,
            record.prompt_text,
        )
    )
    return merged


def merge_trajectory_sessions(  # ---- 2
    live_sessions: dict[str, list[TrajectoryEvent]],
    existing_sessions: dict[str, list[TrajectoryEvent]] | None,
) -> dict[str, list[TrajectoryEvent]]:
    """직전 L4 실행 궤적과 라이브 궤적을 길이 비교 없이 항상 합집합 병합한다 (EC-12 컴팩션 유실 방지)."""
    merged_sessions: dict[str, list[TrajectoryEvent]] = {
        session_id: list(events) for session_id, events in live_sessions.items() if events
    }
    if not existing_sessions:
        return merged_sessions

    for session_id, archived_events in existing_sessions.items():
        if not archived_events:
            continue
        if session_id not in merged_sessions:
            merged_sessions[session_id] = list(archived_events)
            continue
        union_map: dict[tuple[int, str, str, str, str], TrajectoryEvent] = {}
        for event in archived_events:
            union_map[(event.step_index, event.role, event.tool_name, event.timestamp_iso, event.content)] = event
        for event in merged_sessions[session_id]:
            union_map[(event.step_index, event.role, event.tool_name, event.timestamp_iso, event.content)] = event
        merged_sessions[session_id] = sorted(
            union_map.values(),
            key=lambda event: (
                _safe_finite_timestamp(event.sort_ts),
                event.step_index,
                event.role,
                event.tool_name,
                event.content,
            ),
        )
    return merged_sessions


# ======== 노트 ========
# 1 결정적 O(K log K) 프롬프트 병합기
#   설명: 기존 O(K^2) 선형 탐색을 bisect 이진 탐색으로 교체하고, sort_ts <= 0.0 레코드는
#     세션·채널·본문 완전 일치 시에만 중복 제거해 서로 다른 세션 오탐을 방지했다(EC-24, EC-25).
#   관련: 데이터 중심 어플리케이션 설계 Ch.11 (스트림 시간창), Code Complete 2 Ch.25
#   개념: 시간창 중복 제거, 이진 탐색(bisect), 결정적 정렬
# 2 무조건 합집합 L4 궤적 병합
#   설명: 기존 elif len(old_evs) > len(live_evs) 조건은 원본 로그가 컴팩션되어 길이가 유지·증가할 때
#     앞부분 스텝을 영구 증발시켰다(EC-12). 단일 함수에서 항상 합집합 병합을 수행한다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.1 (신뢰성), 리팩터링 2판 Ch.3 (중복 제거)
#   개념: Append-only 합집합 병합, 컴팩션 생존 불변식
