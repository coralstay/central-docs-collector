# ---
# title: collector/domain.py
# description: L0 커널 및 L1 순수 도메인 모듈 묶음 파사드 및 레거시 공개 심볼 테이블 (L1 Domain Facade)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] L5 진입점 파사드(central-docs-collector.py)가 L0·L1 내부 모듈 9개를 개별 임포트해
#   FF-06 내부 팬아웃(Ce=19)과 총 임포트 예산(25 > 15)을 초과하는 문제를 응집된 도메인 파사드로 해결한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (Afferent/Efferent Coupling Ca/Ce),
#   클린 소프트웨어 Ch.28 (CCP · REP), 리팩터링 2판 (Extract Module · Facade).
#   참고 표준: ISO/IEC 25010:2023 (Modularity · Modifiability), dev-toolchain decision-26.
# [동작] L0/L1 순수 도메인 모듈과 central-docs-collector.py 호환 상수·모델 딕셔너리(LEGACY_PUBLIC_SYMBOLS)를 노출한다.
# [확인] test_advanced_quality.py (L0/L1 무-I/O 경계·Ce<=12 피트니스) 및 arch-fitness.py --strict로 검증한다.
# [한계] 파사드 재노출 전용이며 어떠한 OS/파일시스템 I/O도 포함하지 않는다.
from __future__ import annotations

from collector import (
    buckets,
    classifier,
    config,
    dedup,
    hierarchy_specs,
    markdown,
    models,
    paths,
    redaction,
    text_utils,
    trajectory_formatter,
)

_CONFIG_EXPORT_NAMES: tuple[str, ...] = (
    "AGENT_EXACT_NAMES", "ALLOWED_SKILL_HOOK_EXTS", "AUDIT_BASELINE_ROW_RE", "BACKTICK_RUN_RE",
    "CATEGORY_META", "CURSOR_QUERY_RE", "CURSOR_TS_RE", "DECISION_DIGEST_SUBCATS",
    "DESIGN_CONFIG_NAMES", "DESIGN_DOC_NAMES", "EMAIL_RE", "EXCLUDED_DIR_NAMES",
    "EXTERNAL_NOISE_DIRS", "GENERATED_TS_LINE_RE", "INTERNAL_MESSAGE_PREFIXES", "LEGACY_PROJECT_ALIASES",
    "MAX_FLAT_FILENAME_BYTES", "OPS_SEC_EXACT_NAMES", "PROMPT_EXACT_NAMES", "PUBLIC_BLOCKED_FILENAMES",
    "PUBLIC_BLOCKED_PATH_TOKENS", "PURE_PASTED_PLACEHOLDER_RE", "READ_ONLY_BULK_TOOLS", "REDACTION_PATTERNS",
    "SAFE_EMAIL_DOMAINS", "SECRET_FILE_NAMES", "SECRET_SUFFIXES", "SECURITY_POLICY_NAMES",
    "SHOWCASE_MAX_MD_BYTES", "SYSTEM_INTERRUPT_MARKERS", "TRAJECTORY_MAX_ARG_CHARS",
    "TRAJECTORY_MAX_TOOL_OUTPUT_CHARS", "TRIVIAL_CLI_COMMANDS", "USER_REQUEST_RE",
    "UUID_DIR_RE", "WORKSPACE_DOC_EXTENSIONS",
)
_HIERARCHY_EXPORT_NAMES: tuple[str, ...] = (
    "CHIP_HUYEN_REFERENCES", "HIERARCHY_LAYER_META", "HIERARCHY_LAYER_SPECS", "HIERARCHY_REFERENCES",
)
_MODEL_EXPORT_NAMES: tuple[str, ...] = (
    "AuditSnapshot", "CollectedItem", "CollectOptions", "GitCommitRecord", "PromptRecord",
    "RedactionContext", "RedactionRule", "ScanCandidate", "SessionArchiveMeta",
    "ShowcasePageMeta", "TrajectoryEvent", "TrajectoryStats",
)

LEGACY_PUBLIC_SYMBOLS: dict[str, object] = {
    **{name: getattr(config, name) for name in _CONFIG_EXPORT_NAMES},
    **{name: getattr(hierarchy_specs, name) for name in _HIERARCHY_EXPORT_NAMES},
    **{name: getattr(models, name) for name in _MODEL_EXPORT_NAMES},
    "_nfc": text_utils.normalize_unicode_nfc,
    "should_skip_path": classifier.should_skip_path,
    "detect_project_name": text_utils.detect_project_name,
    "_parse_timestamp": text_utils.parse_timestamp,
    "_extract_user_text_from_claude_message": text_utils.extract_claude_user_text,
    "_merge_prompt_records": dedup.merge_and_deduplicate_prompt_records,
    "format_size": text_utils.format_size,
    "_escape_md_table": markdown.escape_md_table,
    "_wrap_markdown_code_block": markdown.wrap_markdown_code_block,
    "_summarize_tool_call_args": trajectory_formatter.summarize_tool_call_args,
    "_summarize_tool_output": trajectory_formatter.summarize_tool_output,
    "classify_hierarchy_layer": classifier.classify_hierarchy_layer,
}

__all__ = [
    "LEGACY_PUBLIC_SYMBOLS",
    "buckets",
    "classifier",
    "config",
    "dedup",
    "hierarchy_specs",
    "markdown",
    "models",
    "paths",
    "redaction",
    "text_utils",
    "trajectory_formatter",
]
