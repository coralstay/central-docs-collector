# ---
# title: collector/__init__.py
# description: PEP 562 지연 로딩 기반 central-docs-collector 공개 패키지 파사드 (L5 Lazy Package Facade)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 __init__.py는 collector.cli(L4)·collector.pipeline(L4)를 모듈 로드 시점에 즉시 임포트해
#   L0 커널(collector.models) 하나만 임포트해도 전체 34개 모듈과 8개 I/O stdlib 모듈(fcntl·sqlite3·subprocess 등)이
#   연쇄 로드되는 심각한 모듈성 파괴와 부분 감사 시 순환 임포트를 유발했다. PEP 562 지연 __getattr__로 해결한다.
#   참고 도서: 만들면서 배우는 클린아키텍처 (의존성 규칙), 클린 소프트웨어 (ADP · SDP · REP),
#   소프트웨어 아키텍처 The Hard Parts (모듈성·안정 인터페이스), 리팩터링 2판 (Extract Module).
#   참고 표준: PEP 562 (Module __getattr__ and __dir__), ISO/IEC 25010:2023 (Modularity·Reusability).
# [동작] 모듈 로드 시에는 아무 하위 모듈도 즉시 임포트하지 않으며, 공개 심볼 접근 시에만
#   importlib.import_module로 해당 심볼을 지연 로드해 globals()에 캐시한다.
# [확인] test_advanced_quality.py (격리 서브프로세스 sys.modules 측정: collector.models/config/redaction 임포트 시
#   L2~L4 및 I/O stdlib 0건 로드) 및 arch-fitness.py --strict로 검증한다.
# [한계] 정적 타입 체커용 심볼 바인딩은 TYPE_CHECKING 블록에만 존재한다.
"""PEP 562 지연 로딩 기반 central-docs-collector 공개 패키지 파사드."""
from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collector.cli import build_arg_parser, run_cli
    from collector.locking import ExclusiveFileLock
    from collector.models import (
        AuditSnapshot,
        CollectedItem,
        CollectOptions,
        GitCommitRecord,
        PromptRecord,
        RedactionContext,
        RedactionRule,
        ScanCandidate,
        SessionArchiveMeta,
        ShowcasePageMeta,
        TrajectoryEvent,
        TrajectoryStats,
    )
    from collector.paths import COLLECTOR_VERSION
    from collector.pipeline import CollectCommand
    from collector.runtime import RuntimeContext

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "COLLECTOR_VERSION": ("collector.paths", "COLLECTOR_VERSION"),
    "AuditSnapshot": ("collector.models", "AuditSnapshot"),
    "CollectCommand": ("collector.pipeline", "CollectCommand"),
    "CollectOptions": ("collector.models", "CollectOptions"),
    "CollectedItem": ("collector.models", "CollectedItem"),
    "ExclusiveFileLock": ("collector.locking", "ExclusiveFileLock"),
    "GitCommitRecord": ("collector.models", "GitCommitRecord"),
    "PromptRecord": ("collector.models", "PromptRecord"),
    "RedactionContext": ("collector.models", "RedactionContext"),
    "RedactionRule": ("collector.models", "RedactionRule"),
    "RuntimeContext": ("collector.runtime", "RuntimeContext"),
    "ScanCandidate": ("collector.models", "ScanCandidate"),
    "SessionArchiveMeta": ("collector.models", "SessionArchiveMeta"),
    "ShowcasePageMeta": ("collector.models", "ShowcasePageMeta"),
    "TrajectoryEvent": ("collector.models", "TrajectoryEvent"),
    "TrajectoryStats": ("collector.models", "TrajectoryStats"),
    "build_arg_parser": ("collector.cli", "build_arg_parser"),
    "run_cli": ("collector.cli", "run_cli"),
}

__all__ = [
    "COLLECTOR_VERSION",
    "AuditSnapshot",
    "CollectCommand",
    "CollectOptions",
    "CollectedItem",
    "ExclusiveFileLock",
    "GitCommitRecord",
    "PromptRecord",
    "RedactionContext",
    "RedactionRule",
    "RuntimeContext",
    "ScanCandidate",
    "SessionArchiveMeta",
    "ShowcasePageMeta",
    "TrajectoryEvent",
    "TrajectoryStats",
    "build_arg_parser",
    "run_cli",
]


def __getattr__(name: str) -> object:  # ---- 1
    """PEP 562 지연 속성 조회: 최초 접근 시점에만 하위 계층 모듈을 로드한다."""
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """공개 지연 심볼 목록을 포함한 모듈 속성 목록을 반환한다."""
    return sorted(set(globals().keys()) | set(__all__))


# ======== 노트 ========
# 1 PEP 562 지연 임포트 파사드
#   설명: Python은 collector.models 임포트 전 반드시 collector/__init__.py를 먼저 실행한다.
#     지연 __getattr__로 L0/L1 임포트 시 L2~L4 I/O 모듈의 연쇄 로드를 0건으로 차단한다.
#   관련: PEP 562 (https://peps.python.org/pep-0562/), 만들면서 배우는 클린아키텍처
#   개념: 지연 로딩(PEP 562), 의존성 격리
