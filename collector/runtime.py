# ---
# title: collector/runtime.py
# description: Hexagonal RuntimeContext 포트(격리 환경변수·default_target_dir·launchd_label 바인딩) 및 워크스페이스 스캔 루트 SSOT (L2 Ports)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ports.py가 RuntimeContext·fcntl 락·SQLite·심링크 가드·정화 로더 7개 책임을 혼합해
#   total_imports=17, Ca=23, SDP 역전(ports -> redaction), RuntimeContext.__post_init__ CC=17을 유발했고,
#   DEFAULT_TARGET_DIR·LAUNCHD_LABEL 브리지 누락과 격리 RuntimeContext(home_dir=...)로의 호스트 XDG_CONFIG_HOME
#   누출 결함이 발생했다. RuntimeContext만 전용 포트 모듈로 분리해 낮은 결합도와 완전한 격리를 보장한다.
#   참고 도서: 만들면서 배우는 클린아키텍처 Ch.3-4 (Hexagonal Ports & Adapters), 클린 소프트웨어 Ch.8·11·20 (SRP·DIP·SDP),
#   소프트웨어 아키텍처 The Hard Parts (Ca/Ce·Instability), 리팩터링 2판 (Facade/Seam 보존).
#   참고 표준: ISO/IEC 25010:2023 (Modularity·Testability), ISO/IEC/IEEE 42010:2022, dev-toolchain decision-26.
# [동작] 매핑 기반 __post_init__(CC<=7)으로 모든 경로 필드를 비-None Path로 확정하고,
#   격리 컨텍스트에서는 호스트 환경변수 누출 없이 주입 경로/env만 사용해 정화 설정 경로를 결정한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (XDG 격리·DEFAULT_TARGET_DIR·LAUNCHD_LABEL 회귀)로 검증한다.
# [한계] 파일시스템 락·SQLite·심링크 보안 검사는 각각 locking.py·io_adapters.py·path_security.py가 전담한다.
from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from collector.env_paths import (
    CLAUDE_HOME,
    CODEX_HOME,
    CURSOR_HOME,
    DEFAULT_TARGET_DIR,
    DEFAULT_WORKSPACE_DIR,
    GEMINI_HOME,
    LAUNCH_AGENTS_DIR,
    LAUNCHD_LOGS_DIR,
    REDACTION_CONFIG_PATH,
    get_home_dir,
    resolve_redaction_config_path,
)
from collector.models import ScanCandidate
from collector.paths import (
    LAUNCH_AGENTS_REL_PARTS,
    LAUNCHD_LABEL,
    LAUNCHD_LOGS_REL_PARTS,
    REDACTION_CONFIG_REL_PARTS,
    SIBLING_WORKSPACE_NAME,
)

if TYPE_CHECKING:
    LegacyCandidateTuple = tuple[Path, str, str, str, str, str]
    ScanOverrideFn = Callable[[Path, bool], Sequence[ScanCandidate | LegacyCandidateTuple]]
_UNSET: Any = object()

_HOME_DEFAULT_PATH_SPECS: tuple[tuple[str, tuple[str, ...], Path], ...] = (
    ("default_workspace_dir", ("githubs",), DEFAULT_WORKSPACE_DIR),
    ("default_target_dir", ("central-docs",), DEFAULT_TARGET_DIR),
    ("claude_home", (".claude",), CLAUDE_HOME),
    ("gemini_home", (".gemini",), GEMINI_HOME),
    ("codex_home", (".codex",), CODEX_HOME),
    ("cursor_home", (".cursor",), CURSOR_HOME),
    ("launch_agents_dir", LAUNCH_AGENTS_REL_PARTS, LAUNCH_AGENTS_DIR),
    ("launchd_logs_dir", LAUNCHD_LOGS_REL_PARTS, LAUNCHD_LOGS_DIR),
    ("redaction_config_path", REDACTION_CONFIG_REL_PARTS, REDACTION_CONFIG_PATH),
)


def _default_local_now() -> datetime:
    """현재 로컬 타임존 aware datetime을 반환한다."""
    return datetime.now().astimezone()


def _is_unset(value: object) -> bool:
    """초기화 인자가 미지정(_UNSET) 또는 None인지 판별한다."""
    return value is _UNSET or value is None


@dataclass
class RuntimeContext:  # ---- 1
    """전역 경로·라벨·환경변수·시계·스캐너 훅을 명시적으로 주입하는 Hexagonal RuntimeContext."""

    default_workspace_dir: Path = _UNSET
    default_target_dir: Path = _UNSET
    claude_home: Path = _UNSET
    gemini_home: Path = _UNSET
    codex_home: Path = _UNSET
    cursor_home: Path = _UNSET
    launch_agents_dir: Path = _UNSET
    launchd_logs_dir: Path = _UNSET
    redaction_config_path: Path = _UNSET
    now_provider: Callable[[], datetime] = _default_local_now
    home_dir: Path = _UNSET
    launchd_label: str = LAUNCHD_LABEL
    scan_workspace_override: ScanOverrideFn | None = None
    env: Mapping[str, str] | None = None
    use_env_redaction: bool | None = None

    def __post_init__(self) -> None:
        """미지정 경로 필드를 홈 기준 비-None Path로 확정하고 격리 환경변수 정책을 결정한다."""
        explicit_home = None if _is_unset(self.home_dir) else self.home_dir
        explicit_redaction = not _is_unset(self.redaction_config_path)
        self.home_dir = explicit_home if explicit_home is not None else get_home_dir()

        for attr_name, rel_parts, fallback_path in _HOME_DEFAULT_PATH_SPECS:
            if _is_unset(getattr(self, attr_name)):
                resolved = explicit_home.joinpath(*rel_parts) if explicit_home is not None else fallback_path
                setattr(self, attr_name, resolved)

        if self.use_env_redaction is None:
            isolated = explicit_redaction or (explicit_home is not None and self.env is None)
            self.use_env_redaction = not isolated

    def resolve_redaction_path(self) -> Path:  # ---- 2
        """격리 여부를 존중해 사용자 정의 정화 설정 파일 경로를 결정한다."""
        if not self.use_env_redaction:
            return self.redaction_config_path
        return resolve_redaction_config_path(
            explicit_path=None,
            default_path=self.redaction_config_path,
            env=self.env,
        )

    def has_explicit_redaction_env(self) -> bool:
        """CENTRAL_DOCS_REDACTION_FILE 환경변수가 명시 지정되었는지 반환한다."""
        if not self.use_env_redaction:
            return False
        source_env = os.environ if self.env is None else self.env
        return bool(str(source_env.get("CENTRAL_DOCS_REDACTION_FILE", "")).strip())

    def current_local_timestamp(self, time_format: str = "%Y-%m-%d %H:%M:%S") -> str:
        """주입된 시계 포트에서 포맷팅된 로컬 시각 문자열을 반환한다."""
        return self.now_provider().strftime(time_format)

    def current_iso_timestamp(self) -> str:
        """주입된 시계 포트에서 ISO-8601 타임스탬프 문자열을 반환한다."""
        return self.now_provider().isoformat()

    def global_ai_homes(self) -> tuple[Path, Path, Path, Path]:
        """4대 글로벌 AI 홈 경로 튜플을 반환한다."""
        return (self.claude_home, self.gemini_home, self.codex_home, self.cursor_home)


def resolve_workspace_scan_roots(
    workspace_root: Path,
    runtime_context: RuntimeContext,
) -> list[tuple[Path, str | None]]:
    """기본 워크스페이스 스캔·동기화·감사·Git 탐색이 공유하는 허용 스캔 루트(SSOT)를 반환한다."""
    roots_to_scan: list[tuple[Path, str | None]] = [(workspace_root, None)]
    with contextlib.suppress(OSError, RuntimeError):
        if workspace_root.resolve() == runtime_context.default_workspace_dir.resolve():
            sibling_workspace_dir = workspace_root.parent / SIBLING_WORKSPACE_NAME
            if sibling_workspace_dir.is_dir():
                roots_to_scan.append((sibling_workspace_dir, SIBLING_WORKSPACE_NAME))
    return roots_to_scan


# ======== 노트 ========
# 1 테이블 기반 __post_init__ 및 비-None 경로 계약
#   설명: 8개의 반복 if-is-None 분기(CC=17)를 _HOME_DEFAULT_PATH_SPECS 루프로 통합해 CC<=7을 달성하고
#     초기화 완료 후 모든 경로 필드가 비-None Path임을 타입과 런타임 모두에서 보장한다.
#   관련: 만들면서 배우는 클린아키텍처 Ch.4, 클린 소프트웨어 Ch.8·11
#   개념: Ports & Adapters, 데이터 주도 초기화
# 2 격리 RuntimeContext의 호스트 환경변수 누출 차단
#   설명: 호출자가 RuntimeContext(home_dir=isolated) 또는 redaction_config_path를 명시 주입하면
#     호스트 XDG_CONFIG_HOME/CENTRAL_DOCS_REDACTION_FILE이 격리 실행을 오염시키지 않도록 차단한다.
#   관련: 만들면서 배우는 클린아키텍처 Ch.3-4, ISO/IEC 25010:2023 Testability
#   개념: 컨텍스트 격리, 결정적 테스트
