# ---
# title: collector/writers/audit.py
# description: 완전성 검증·단조증가 불변식 평가기(Split Phase) 및 COVERAGE_AUDIT.md 라이터 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 12개 파라미터 193줄 함수 generate_coverage_audit_markdown을 AuditSnapshot Parameter Object +
#   Split Phase(평가/렌더링 분리)로 리팩터링하고, TrajectoryStats Value Object 적용 및
#   evaluate_coverage_audit(CC=15)·_render_coverage_audit_markdown(CC=16)을 저복잡도 헬퍼로 분해한다.
#   참고 도서: 리팩터링 2판 Ch.6 (Split Phase·Introduce Parameter Object·Extract Function), 오브젝트 Ch.5,
#   굳코드 배드코드 Ch.4 (오류 방어), 소프트웨어 아키텍처 The Hard Parts (SSOT·Connascence 축소).
#   참고 표준: RFC 8259, POSIX Pathname 규약, ISO/IEC 25010:2023.
# [동작] 워크스페이스 문서 커버리지·단조성·Claude TTL 상태를 평가(AuditEvaluation)한 뒤
#   COVERAGE_AUDIT.md를 원자적으로 기록하며, 스냅샷 불변 시 기준선·시각 행을 보존한다.
# [확인] test_central_docs_collector.py, test_resilience_quality.py (FI-2·EC-14·EC-28),
#   test_advanced_quality.py (CC<=12 피트니스·손상 파일 회귀)로 검증한다.
# [한계] 읽기 전용 감사만 수행하며 미분류 문서의 자동 분류 수정은 하지 않는다.
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

from collector.classifier import WorkspaceWalkPolicy
from collector.config import (
    AUDIT_BASELINE_ROW_RE,
    DECISION_DIGEST_SUBCATS,
    GENERATED_TS_LINE_RE,
    WORKSPACE_DOC_EXTENSIONS,
)
from collector.filesystem import write_text_atomic_if_changed
from collector.models import AuditEvaluation, AuditSnapshot
from collector.path_security import (
    is_safe_non_symlink_scoped_file,
    is_secret_or_blocked_with_symlink,
    read_text_nofollow,
    scoped_write_security,
)
from collector.redaction import sanitize_public_text
from collector.runtime import RuntimeContext, resolve_workspace_scan_roots
from collector.text_utils import normalize_unicode_nfc, strip_nul_bytes


def _collect_resolved_source_set(snapshot: AuditSnapshot) -> set[str]:  # ---- 1
    """이미 수집된 원본 파일 경로를 NUL·순환심링크 안전하게 NFC resolved 집합으로 구축한다 (EC-14)."""
    collected_resolved_nfc: set[str] = set()
    for collected_item in snapshot.items:
        if collected_item.source_path:
            safe_source = strip_nul_bytes(collected_item.source_path)
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                collected_resolved_nfc.add(normalize_unicode_nfc(str(Path(safe_source).expanduser().resolve())))
    if snapshot.collected_sources:
        for source_path in snapshot.collected_sources:
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                collected_resolved_nfc.add(normalize_unicode_nfc(str(source_path.resolve())))
    return collected_resolved_nfc


def _audit_single_workspace_root(
    scan_root: Path,
    collected_resolved_nfc: set[str],
    walk_errors: list[str],
) -> tuple[list[str], int, int]:
    """단일 워크스페이스 루트에서 미분류 문서·제외 노이즈·제외 시크릿 수를 감사한다."""
    unclassified_docs: list[str] = []
    excluded_noise_docs = 0
    excluded_secret_files = 0

    def _on_walk_error(error: OSError) -> None:
        failed_target = getattr(error, "filename", None) or str(scan_root)
        walk_errors.append(f"감사 중 디렉터리 접근 불가(권한/I/O 오류): {failed_target}")

    for root_dir, dirnames, filenames in os.walk(scan_root, onerror=_on_walk_error):
        root_path = Path(root_dir)
        in_sample = "sample" in root_path.relative_to(scan_root).parts
        kept_dirs, noise_delta = _filter_audit_dirnames(dirnames, in_sample)
        excluded_noise_docs += noise_delta
        dirnames[:] = kept_dirs

        for filename in sorted(filenames, key=lambda name: (normalize_unicode_nfc(name), name)):
            file_path = root_path / filename
            if file_path.is_symlink():
                continue
            if is_secret_or_blocked_with_symlink(file_path):
                excluded_secret_files += 1
                continue
            if file_path.suffix.lower() not in WORKSPACE_DOC_EXTENSIONS:
                continue
            unclassified_entry = _check_unclassified_doc(file_path, scan_root, collected_resolved_nfc)
            if unclassified_entry is not None:
                unclassified_docs.append(unclassified_entry)
    return unclassified_docs, excluded_noise_docs, excluded_secret_files


def _filter_audit_dirnames(dirnames: list[str], in_sample: bool) -> tuple[list[str], int]:
    """공유 WorkspaceWalkPolicy로 감사 제외 디렉터리를 가지치기하고 노이즈 제외 건수를 반환한다."""
    kept_dirs: list[str] = []
    excluded_noise_count = 0
    for dirname in sorted(dirnames, key=lambda name: (normalize_unicode_nfc(name), name)):
        if WorkspaceWalkPolicy.is_hard_excluded_dir(dirname):
            continue
        if WorkspaceWalkPolicy.is_external_noise_dir(dirname, in_sample_dir=in_sample, include_local=True):
            excluded_noise_count += 1
            continue
        kept_dirs.append(dirname)
    return kept_dirs, excluded_noise_count


def _check_unclassified_doc(file_path: Path, scan_root: Path, collected_resolved_nfc: set[str]) -> str | None:
    """비어 있지 않은 문서 파일이 수집 집합에 누락되었으면 표시 경로를 반환한다."""
    try:
        resolved = file_path.resolve()
        if resolved.stat().st_size == 0:
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    if normalize_unicode_nfc(str(resolved)) in collected_resolved_nfc:
        return None
    try:
        display_relative_path = normalize_unicode_nfc(file_path.relative_to(scan_root).as_posix())
    except ValueError:
        display_relative_path = normalize_unicode_nfc(str(file_path))
    return f"{scan_root.name}/{display_relative_path}"


def _inspect_claude_ttl_status(include_global: bool, claude_home: Path) -> str:
    """~/.claude/settings.json의 cleanupPeriodDays 설정 상태를 심링크/*.bak 차단·O_NOFOLLOW로 요약한다."""
    if not include_global:
        return "확인 안 함 (--no-global)"
    claude_settings_path = claude_home / "settings.json"
    try:
        if not is_safe_non_symlink_scoped_file(claude_settings_path, claude_home):
            return "settings.json 없음"
        claude_settings_data = json.loads(read_text_nofollow(claude_settings_path, encoding="utf-8"))
        if not isinstance(claude_settings_data, dict):
            return "파싱 불가 (+ Append-only 영구 보존 활성)"
        ttl_value = claude_settings_data.get("cleanupPeriodDays")
        if ttl_value is None:
            return "미설정 (Claude 기본 30일 자동 삭제 — 단, Append-only 병합으로 아카이브 영구 보존 활성)"
        return f"`cleanupPeriodDays = {ttl_value}` (+ Append-only 영구 보존 활성)"
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, AttributeError, RecursionError):
        return "파싱 불가 (+ Append-only 영구 보존 활성)"


def _sanitize_audit_strings(
    entries: list[str],
    snapshot: AuditSnapshot,
    home_dir: Path,
) -> list[str]:
    """공개 정화가 활성일 때 감사 경고·미분류 경로에서 호스트 계정명과 커스텀 PII를 마스킹한다."""
    redaction_context = snapshot.redaction_context
    should_sanitize = (
        redaction_context.enabled if redaction_context is not None else snapshot.redaction_stats is not None
    )
    if not should_sanitize:
        return entries
    rules = redaction_context.custom_rules if redaction_context is not None else None
    return [sanitize_public_text(entry, custom_rules=rules, stats=None, home_dir=home_dir) for entry in entries]


def _build_audit_warnings(
    snapshot: AuditSnapshot,
    current_decisions: int,
    unclassified_docs: list[str],
    walk_errors: list[str],
) -> list[str]:
    """단조 증가 불변식 위반, 미분류 문서, 디렉터리 접근 오류 경고를 집계한다."""
    warnings: list[str] = list(snapshot.extra_warnings)
    previous_prompts = snapshot.previous_stats.get("extracted_prompt_count", 0)
    previous_decisions = snapshot.previous_stats.get("decision_digest_count", 0)
    if snapshot.include_global and previous_prompts > 0 and snapshot.prompt_count < previous_prompts:
        warnings.append(f"프롬프트 수 감소 감지: 이전 {previous_prompts:,}건 -> 현재 {snapshot.prompt_count:,}건")
    if previous_decisions > 0 and current_decisions < int(previous_decisions * 0.9):
        warnings.append(f"핵심 결정 문서 10% 이상 감소 감지: 이전 {previous_decisions:,}개 -> 현재 {current_decisions:,}개")
    if unclassified_docs:
        warnings.append(f"미분류 문서 파일 {len(unclassified_docs)}건 발견 (확인 필요)")
    for walk_error in walk_errors:
        if walk_error not in warnings:
            warnings.append(walk_error)
    return warnings


def evaluate_coverage_audit(
    snapshot: AuditSnapshot,
    runtime_context: RuntimeContext | None = None,
) -> AuditEvaluation:
    """워크스페이스 커버리지·단조 증가 불변식·권한 경고를 순수 평가해 AuditEvaluation을 반환한다."""
    effective_context = runtime_context or RuntimeContext()
    collected_resolved_nfc = _collect_resolved_source_set(snapshot)
    roots_to_audit = [
        scan_root for scan_root, _ in resolve_workspace_scan_roots(snapshot.workspace_root, effective_context)
    ]

    unclassified_docs: list[str] = []
    excluded_noise_docs = 0
    excluded_secret_files = 0
    walk_errors: list[str] = []
    for scan_root in roots_to_audit:
        root_unclassified, root_noise, root_secrets = _audit_single_workspace_root(
            scan_root, collected_resolved_nfc, walk_errors
        )
        unclassified_docs.extend(root_unclassified)
        excluded_noise_docs += root_noise
        excluded_secret_files += root_secrets

    current_decisions = sum(1 for item in snapshot.items if item.subcategory in DECISION_DIGEST_SUBCATS)
    current_commits = sum(len(entries) for entries in snapshot.commits_by_repo.values())
    sanitized_unclassified = _sanitize_audit_strings(unclassified_docs, snapshot, effective_context.home_dir)
    raw_warnings = _build_audit_warnings(snapshot, current_decisions, sanitized_unclassified, walk_errors)
    warnings = _sanitize_audit_strings(raw_warnings, snapshot, effective_context.home_dir)
    claude_ttl_status = _inspect_claude_ttl_status(snapshot.include_global, effective_context.claude_home)
    return AuditEvaluation(
        warnings=warnings, unclassified_docs=sanitized_unclassified, excluded_noise_docs=excluded_noise_docs,
        excluded_secret_files=excluded_secret_files, current_decisions=current_decisions,
        current_commits=current_commits, claude_ttl_status=claude_ttl_status,
    )


def _append_redaction_and_warning_sections(
    lines: list[str],
    snapshot: AuditSnapshot,
    evaluation: AuditEvaluation,
) -> None:
    """COVERAGE_AUDIT.md 하단의 정화 통계·경고 목록·미분류 문서 상세 섹션을 추가한다."""
    if snapshot.redaction_stats is not None:
        total_redacted = sum(snapshot.redaction_stats.values())
        lines.extend([
            "## 3. 공개 대비 다계층 민감정보 · 법적위험 정화 감사 (Public Redaction Summary)", "",
            f"- **총 정화·치환 건수**: **{total_redacted:,}건** *(원본 파일은 무수정 보존, 수집본·프롬프트에만 적용)*", "",
        ])
        if snapshot.redaction_stats:
            lines.extend(["| 필터 카테고리 | 치환 건수 |", "| :--- | ---: |"])
            for redaction_category, redaction_count in sorted(snapshot.redaction_stats.items()):
                lines.append(f"| `{redaction_category}` | {redaction_count:,} |")
            lines.append("")
    if evaluation.warnings:
        lines.extend(["## ⚠️ 경고 목록", ""])
        lines.extend(f"- {warning_message}" for warning_message in evaluation.warnings)
        lines.append("")
    if evaluation.unclassified_docs:
        lines.extend(["### 미분류 문서 상세 (상위 50건)", ""])
        lines.extend(f"- `{doc_path}`" for doc_path in sorted(evaluation.unclassified_docs)[:50])
        lines.append("")


def _render_coverage_audit_markdown(
    snapshot: AuditSnapshot,
    evaluation: AuditEvaluation,
    now_str: str,
) -> str:
    """AuditEvaluation 결과를 COVERAGE_AUDIT.md 마크다운 문자열로 렌더링한다."""
    previous_total = snapshot.previous_stats.get("total_count", 0)
    previous_decisions = snapshot.previous_stats.get("decision_digest_count", 0)
    previous_prompts = snapshot.previous_stats.get("extracted_prompt_count", 0)
    trajectory_stats = snapshot.normalized_trajectory_stats
    status_badge = "✅ PASS (누락·감소 경고 0건)" if not evaluation.warnings else f"⚠️ WARN ({len(evaluation.warnings)}건 확인 필요)"
    total_mark = "✅" if len(snapshot.items) >= previous_total or previous_total == 0 else "ℹ️"
    decision_status_mark = "✅" if previous_decisions == 0 or evaluation.current_decisions >= int(previous_decisions * 0.9) else "⚠️"
    prompt_mark = "✅" if not snapshot.include_global or previous_prompts == 0 or snapshot.prompt_count >= previous_prompts else "⚠️"

    lines: list[str] = [
        "# 🛡️ 완전성 검증 & 누락 감사 리포트 (`COVERAGE_AUDIT`)", "",
        f"- **검증 일시**: `{now_str}`",
        f"- **종합 판정**: **{status_badge}**",
        f"- **Claude 세션 보존 정책**: {evaluation.claude_ttl_status}", "",
        "## 1. 단조 증가 불변식 (Monotonicity Guard)", "",
        "| 지표 | 이전 스냅샷 | 현재 스냅샷 | 변화 | 판정 |",
        "| :--- | ---: | ---: | ---: | :---: |",
        f"| 총 수집 파일 | {previous_total:,} | {len(snapshot.items):,} | {len(snapshot.items) - previous_total:+,} | {total_mark} |",
        f"| 핵심 결정·메모리·규칙·플랜 | {previous_decisions:,} | {evaluation.current_decisions:,} | {evaluation.current_decisions - previous_decisions:+,} | {decision_status_mark} |",
        f"| 영구 보존 프롬프트 (Append-only) | {previous_prompts:,} | {snapshot.prompt_count:,} | {snapshot.prompt_count - previous_prompts:+,} | {prompt_mark} |",
        f"| 이전 아카이브에서 영구 승계된 프롬프트 | - | {snapshot.preserved_prompt_count:,} | - | ✅ |",
        f"| 영구 보존 L4 세션 실행 궤적 (Append-only) | - | {trajectory_stats.session_count:,}개 세션 ({trajectory_stats.event_count:,} 스텝) | - | ✅ |",
        f"| 저장소 Git 커밋 이력 (수동+AI) | - | {evaluation.current_commits:,} ({len(snapshot.commits_by_repo)}개 저장소) | - | ✅ |",
        "", "## 2. 워크스페이스 문서 커버리지 감사", "",
        f"- **의도적 제외 (시크릿/차단 파일)**: `{evaluation.excluded_secret_files:,}개` (보안·저작권 불변식 유지)",
        f"- **의도적 제외 (노이즈·서적 실습·local 디렉터리 진입 차단)**: `{evaluation.excluded_noise_docs:,}개` 폴더",
        f"- **미분류/잠재 누락 문서 (`.md/.adoc/.rst/.org`)**: **{len(evaluation.unclassified_docs)}건**", "",
    ]
    _append_redaction_and_warning_sections(lines, snapshot, evaluation)
    return "\n".join(lines)


def write_coverage_audit_markdown(
    snapshot: AuditSnapshot,
    runtime_context: RuntimeContext | None = None,
) -> tuple[Path, list[str]]:
    """AuditSnapshot을 평가하고 COVERAGE_AUDIT.md를 원자적으로 기록한다."""
    effective_context = runtime_context or RuntimeContext()
    evaluation = evaluate_coverage_audit(snapshot, runtime_context=effective_context)
    audit_path = snapshot.target_dir / "COVERAGE_AUDIT.md"
    new_audit_content = _render_coverage_audit_markdown(snapshot, evaluation, effective_context.current_local_timestamp())

    if snapshot.preserve_if_unchanged and audit_path.is_file() and not audit_path.is_symlink():
        with contextlib.suppress(OSError, UnicodeDecodeError):
            existing_audit = audit_path.read_text(encoding="utf-8")
            normalized_existing_audit = AUDIT_BASELINE_ROW_RE.sub(
                r"\1<PREV>\2<DELTA>\3",
                GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", existing_audit, count=1),
            )
            normalized_new_audit = AUDIT_BASELINE_ROW_RE.sub(
                r"\1<PREV>\2<DELTA>\3",
                GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", new_audit_content, count=1),
            )
            if normalized_existing_audit == normalized_new_audit:
                return audit_path, evaluation.warnings

    with scoped_write_security(target_root=snapshot.target_dir):
        write_text_atomic_if_changed(audit_path, new_audit_content, ignore_timestamp_line=True)
    return audit_path, evaluation.warnings


# ======== 노트 ========
# 1 NUL 바이트 및 순환 심링크 방어
#   설명: 외부 JSONL/매니페스트 source_path에 \x00가 유입되면 Path.resolve()가 ValueError를 던져
#     파이프라인 전체가 중단되었다(EC-14). strip_nul_bytes와 ValueError 포착으로 차단한다.
#   관련: 굳코드 배드코드 Ch.4, RFC 8259, POSIX Pathname
#   개념: NUL 바이트 방어, 방어적 경계 검증
