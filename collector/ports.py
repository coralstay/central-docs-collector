# ---
# title: collector/ports.py
# description: 응집 분리된 L2 포트·인프라 모듈(runtime, locking, path_security, io_adapters)의 하위 호환 재노출 파사드 (L2 Facade)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ports.py가 7개 무관한 책임을 혼합해 total_imports=17, Ca=23, SDP 역전을 유발했다.
#   내부 계층은 응집된 전용 모듈(runtime, locking, path_security, io_adapters)을 직접 참조하고,
#   collector.ports는 기존 테스트·외부 호출자의 호환성만 보존하는 얇은 파사드로 축소한다.
#   참고 도서: 클린 소프트웨어 Ch.8·12·20 (SRP·ISP·SDP), 소프트웨어 아키텍처 The Hard Parts (Ca/Ce 통제),
#   리팩터링 2판 (Extract Module · Facade).
#   참고 표준: ISO/IEC 25010:2023 (Modularity · Compatibility), dev-toolchain decision-26.
# [동작] RuntimeContext, ExclusiveFileLock, 심링크 보안 가드, JSONL/SQLite/정화 규칙 어댑터를 재노출한다.
# [확인] test_advanced_quality.py 및 arch-fitness.py --strict로 검증한다.
# [한계] 신규 내부 모듈은 이 파사드 대신 전용 L2 모듈을 직접 임포트해야 한다.
from __future__ import annotations

from collector.io_adapters import (
    _parse_redaction_rule_group,
    iter_jsonl_dicts,
    iter_nonempty_lines,
    load_custom_redaction_rules,
    read_sqlite_readonly,
)
from collector.locking import ExclusiveFileLock
from collector.path_security import (
    is_collector_self_path,
    is_secret_or_blocked_with_symlink,
    is_symlink_escaping_root,
)
from collector.runtime import RuntimeContext, resolve_workspace_scan_roots

__all__ = [
    "ExclusiveFileLock",
    "RuntimeContext",
    "_parse_redaction_rule_group",
    "is_collector_self_path",
    "is_secret_or_blocked_with_symlink",
    "is_symlink_escaping_root",
    "iter_jsonl_dicts",
    "iter_nonempty_lines",
    "load_custom_redaction_rules",
    "read_sqlite_readonly",
    "resolve_workspace_scan_roots",
]
