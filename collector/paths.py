# ---
# title: collector/paths.py
# description: central-docs-collector 순수 경로 상수·락 파일명 해시 계산 커널 모듈 (L0 Kernel · Zero OS/IO)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 paths.py는 L0 커널임에도 os·tempfile을 임포트하고 모듈 로드 시점에 Path.home()을 8회 실행해
#   클린 아키텍처 의존성 규칙과 L0/L1 무-I/O 순수성을 위반했다. OS 환경·XDG·홈 디렉터리 해석은
#   L2 인프라(collector/env_paths.py)로 분리하고, 이 커널에는 부작용 없는 순수 상수·해시 계산만 남긴다.
#   참고 도서: 만들면서 배우는 클린아키텍처 Ch.2-4 (의존성 규칙·순수 도메인 코어),
#   클린 소프트웨어 Ch.11 (DIP·ADP), 소프트웨어 아키텍처 The Hard Parts (SSOT·모듈성).
#   참고 표준: ISO/IEC 25010:2023 (Modularity·Testability), dev-toolchain decision-26 (Python 3.9+ stdlib 전용).
# [동작] 버전 상수(COLLECTOR_VERSION), 기본 launchd 라벨(LAUNCHD_LABEL), 형제 워크스페이스명,
#   상대 경로 규약 튜플, 타겟 경로 문자열의 결정적 SHA-256 락 파일명 계산 함수를 순수 연산으로 제공한다.
# [확인] test_advanced_quality.py (L0/L1 무-I/O 경계·지연 임포트 격리 피트니스) 및
#   arch-fitness.py --strict, source-header lint --strict, ruff check로 검증한다.
# [한계] 실제 환경변수·홈 디렉터리·임시 디렉터리 조회는 수행하지 않으며 L2 collector/env_paths.py가 담당한다.
from __future__ import annotations

import hashlib

COLLECTOR_VERSION: str = "2.0.0"
LAUNCHD_LABEL: str = "com.coralstay.central-docs"
SIBLING_WORKSPACE_NAME: str = "github-gardenning"
REDACTION_CONFIG_REL_PARTS: tuple[str, ...] = (".config", "coralstay", "central-docs-redaction.json")
LAUNCH_AGENTS_REL_PARTS: tuple[str, ...] = ("Library", "LaunchAgents")
LAUNCHD_LOGS_REL_PARTS: tuple[str, ...] = ("Library", "Logs")


def compute_target_lock_filename(normalized_target: str) -> str:  # ---- 1
    """정규화된 target_dir 문자열로부터 결정적인 24자리 SHA-256 락 파일명을 계산한다."""
    target_digest = hashlib.sha256(normalized_target.encode("utf-8", errors="replace")).hexdigest()[:24]
    return f"{target_digest}.lock"


# ======== 노트 ========
# 1 L0 순수 락 파일명 계산
#   설명: 타겟 경로 해시 계산은 순수 문자열 연산이므로 L0에 두고,
#     XDG_RUNTIME_DIR·tempfile·os.getuid() 조회는 L2 env_paths.py가 조합한다.
#   관련: 만들면서 배우는 클린아키텍처 Ch.2-4, 데이터 중심 어플리케이션 설계 Ch.7
#   개념: 순수 L0 커널, 의존성 분리
