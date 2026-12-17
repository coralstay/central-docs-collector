# ---
# title: collector/scanners.py
# description: 워크스페이스·4대 글로벌 AI 경로 스캐너 (REPO_ROOT 엄격 자기경로·ScanCandidate 반환·심링크 차단) (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 스캐너는 basename 폴백으로 타 저장소 테스트 파일을 collector-script로 오분류하고
#   ScanCandidate를 즉시 6-튜플로 다운그레이드해 syncer에 Connascence of Position을 강제했으며,
#   _sorted_glob 중복과 CC=13 스캐너 함수를 포함했다. REPO_ROOT 정체성 기반 자기경로 검증과
#   순수 ScanCandidate 내부 계약을 확립한다.
#   참고 도서: 오브젝트 Ch.4·8 (의존성 관리), 만들면서 배우는 클린아키텍처 Ch.4 (Adapters),
#   소프트웨어 아키텍처 The Hard Parts (Connascence 축소), Efficient Linux at the Command Line Ch.2,
#   Code Complete 2 Ch.8, 실용주의 프로그래머 (DRY).
#   참고 표준: CWE-59/CWE-61/CWE-200, NIST SP 800-218 (SSDF PW.4), POSIX.1-2024.
# [동작] RuntimeContext와 WorkspaceWalkPolicy로 워크스페이스 및 4대 글로벌 AI 홈을 결정적 스캔하고
#   ScanCandidate 목록을 반환하며 외부 탈출·차단 심링크와 권한 오류를 안전하게 처리한다.
# [확인] test_central_docs_collector.py, test_resilience_quality.py (EC-02·FI-2),
#   test_advanced_quality.py (외부 test_advanced_quality 차단·피트니스)로 검증한다.
# [한계] 읽기 전용 스캔만 수행하며 실제 파일 복사·정화는 syncer(L4)와 filesystem(L2)이 담당한다.
from __future__ import annotations

import os
from pathlib import Path

from collector.classifier import (
    WorkspaceWalkPolicy,
    classify_workspace_path_pure,
    should_skip_path,
)
from collector.config import ALLOWED_SKILL_HOOK_EXTS, PROMPT_EXACT_NAMES
from collector.models import ScanCandidate
from collector.path_security import (
    is_collector_self_path,
    is_safe_scoped_file,
    is_secret_or_blocked_with_symlink,
    sorted_glob,
)
from collector.runtime import RuntimeContext, resolve_workspace_scan_roots
from collector.text_utils import detect_project_name, normalize_unicode_nfc


def classify_workspace_file(
    path: Path,
    workspace_root: Path,
    include_tasks: bool = True,
) -> tuple[str, str] | None:
    """파일 존재·시크릿(심링크 포함)·REPO_ROOT 자기경로 검사 후 순수 규칙 체인으로 (category, subcategory)를 반환한다."""
    if not path.is_file() or is_secret_or_blocked_with_symlink(path):
        return None
    try:
        resolved_path = path.resolve()
    except (OSError, RuntimeError):
        return None
    return classify_workspace_path_pure(
        path=path,
        workspace_root=workspace_root,
        include_tasks=include_tasks,
        is_self_script=is_collector_self_path(resolved_path),
    )


def _scan_single_workspace_root(
    scan_root: Path,
    prefix_override: str | None,
    include_tasks: bool,
    walk_warnings: list[str] | None,
) -> list[ScanCandidate]:
    """단일 워크스페이스 루트를 os.walk 가지치기로 순회하며 심링크 탈출을 차단한다 (EC-02, EC-13)."""
    candidates: list[ScanCandidate] = []

    def _on_walk_error(error: OSError) -> None:
        if walk_warnings is not None:
            failed_target = getattr(error, "filename", None) or str(scan_root)
            walk_warnings.append(f"디렉터리 접근 불가(권한/I/O 오류): {failed_target}")

    for root_dir, dirnames, filenames in os.walk(scan_root, onerror=_on_walk_error):
        root_path = Path(root_dir)
        dirnames[:] = WorkspaceWalkPolicy.filter_walk_dirs(dirnames)
        for filename in sorted(filenames, key=lambda name: (normalize_unicode_nfc(name), name)):
            file_path = root_path / filename
            if file_path.is_symlink():  # ---- 1
                continue
            classified = classify_workspace_file(file_path, scan_root, include_tasks=include_tasks)
            if classified is None:
                continue
            category, subcategory = classified
            relative_str = normalize_unicode_nfc(file_path.relative_to(scan_root).as_posix())
            project = prefix_override if prefix_override else detect_project_name(file_path, scan_root)
            display_rel = f"{prefix_override}/{relative_str}" if prefix_override else relative_str
            candidates.append(ScanCandidate(file_path, category, subcategory, project, "workspace", display_rel))
    return candidates


def scan_workspace(
    workspace_root: Path,
    include_tasks: bool = True,
    runtime_context: RuntimeContext | None = None,
    walk_warnings: list[str] | None = None,
) -> list[ScanCandidate]:
    """워크스페이스를 결정적 순서로 스캔하고 ScanCandidate 목록을 반환한다."""
    effective_context = runtime_context or RuntimeContext()
    candidates: list[ScanCandidate] = []
    for scan_root, prefix_override in resolve_workspace_scan_roots(workspace_root, effective_context):
        candidates.extend(_scan_single_workspace_root(scan_root, prefix_override, include_tasks, walk_warnings))
    return candidates


def _scan_claude_direct_and_logs(claude_home: Path) -> list[ScanCandidate]:
    """~/.claude 기본 설정·히스토리·hooks-logs·plans 파일을 스캔한다."""
    found: list[ScanCandidate] = []
    direct_targets = (
        (claude_home / "CLAUDE.md", "agent", "global-claude-doc", "~/.claude/CLAUDE.md"),
        (claude_home / "settings.json", "agent", "global-claude-config", "~/.claude/settings.json"),
        (claude_home / "history.jsonl", "prompt", "claude-prompt-history", "~/.claude/history.jsonl"),
        (claude_home / "hooks-logs" / "dead-end-registry.jsonl", "decision", "dead-end-registry", "~/.claude/hooks-logs/dead-end-registry.jsonl"),
        (claude_home / "hooks-logs" / "bounty-board.json", "decision", "bounty-board", "~/.claude/hooks-logs/bounty-board.json"),
        (claude_home / "hooks-logs" / "recap-archive.jsonl", "prompt", "session-recap-archive", "~/.claude/hooks-logs/recap-archive.jsonl"),
        (claude_home / "hooks-logs" / "config-watch.jsonl", "ops-sec", "hook-config-watch", "~/.claude/hooks-logs/config-watch.jsonl"),
        (claude_home / "hooks-logs" / "nerf-receipts.jsonl", "decision", "hook-nerf-receipts", "~/.claude/hooks-logs/nerf-receipts.jsonl"),
        (claude_home / "hooks-logs" / "dead-rules-audit.jsonl", "decision", "dead-rules-audit", "~/.claude/hooks-logs/dead-rules-audit.jsonl"),
        (claude_home / "hooks-logs" / "context-hogs.jsonl", "ops-sec", "context-hogs-log", "~/.claude/hooks-logs/context-hogs.jsonl"),
    )
    for target_path, category, subcategory, display_rel_path in direct_targets:
        if is_safe_scoped_file(target_path, claude_home):
            found.append(ScanCandidate(target_path, category, subcategory, "global-claude", "global-claude", display_rel_path))

    glob_specs = (
        (claude_home / "hooks-logs" / "standup", "*.md", "prompt", "daily-standup-log", "~/.claude/hooks-logs/standup"),
        (claude_home / "hooks-logs" / "pipeline", "*.json", "ops-sec", "hook-pipeline-log", "~/.claude/hooks-logs/pipeline"),
        (claude_home / "plans", "*.md", "agent", "claude-plan", "~/.claude/plans"),
    )
    for folder, pattern, category, subcategory, display_prefix in glob_specs:
        for candidate_path in sorted_glob(folder, pattern):
            if is_safe_scoped_file(candidate_path, claude_home):
                found.append(
                    ScanCandidate(
                        candidate_path, category, subcategory, "global-claude", "global-claude",
                        f"{display_prefix}/{candidate_path.name}",
                    )
                )
    return found


def _scan_claude_skills(claude_home: Path) -> list[ScanCandidate]:
    """~/.claude/skills 하위 허용 확장자 스킬 파일을 스캔한다."""
    found: list[ScanCandidate] = []
    skills_dir = claude_home / "skills"
    for candidate_path in sorted_glob(skills_dir, "*", recursive=True):
        if not is_safe_scoped_file(candidate_path, claude_home) or should_skip_path(candidate_path, skills_dir):
            continue
        rel_parts = candidate_path.relative_to(skills_dir).parts
        if ("synced" in rel_parts and "scripts" in rel_parts) or candidate_path.suffix.lower() not in ALLOWED_SKILL_HOOK_EXTS:
            continue
        rel = normalize_unicode_nfc(candidate_path.relative_to(claude_home).as_posix())
        found.append(ScanCandidate(candidate_path, "skill", "global-claude-skill", "global-claude", "global-claude", f"~/.claude/{rel}"))
    return found


def _scan_claude_hooks(claude_home: Path) -> list[ScanCandidate]:
    """~/.claude/hooks 하위 실행 훅 스크립트를 스캔한다."""
    found: list[ScanCandidate] = []
    hooks_dir = claude_home / "hooks"
    for candidate_path in sorted_glob(hooks_dir, "*", recursive=True):
        if not is_safe_scoped_file(candidate_path, claude_home) or should_skip_path(candidate_path, hooks_dir):
            continue
        if candidate_path.name.startswith("test_"):
            continue
        if candidate_path.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS or candidate_path.suffix == "":
            rel = normalize_unicode_nfc(candidate_path.relative_to(claude_home).as_posix())
            found.append(ScanCandidate(candidate_path, "skill", "global-claude-hook", "global-claude", "global-claude", f"~/.claude/{rel}"))
    return found


def _scan_claude_memories_and_extensions(claude_home: Path) -> list[ScanCandidate]:
    """~/.claude/projects/*/memory, chub-content, central-docs, skills, hooks를 스캔한다."""
    found: list[ScanCandidate] = []
    for candidate_path in sorted_glob(claude_home / "projects", "*/memory/*.md"):
        if is_safe_scoped_file(candidate_path, claude_home, require_non_empty=True):
            rel = normalize_unicode_nfc(candidate_path.relative_to(claude_home).as_posix())
            category = "decision" if "decision" in candidate_path.name.lower() else "agent"
            found.append(ScanCandidate(candidate_path, category, "claude-project-memory", "global-claude", "global-claude", f"~/.claude/{rel}"))

    for candidate_path in sorted_glob(claude_home / "chub-content", "*.md", recursive=True):
        if is_safe_scoped_file(candidate_path, claude_home, require_non_empty=True):
            rel = normalize_unicode_nfc(candidate_path.relative_to(claude_home).as_posix())
            found.append(ScanCandidate(candidate_path, "agent", "claude-chub-doc", "global-claude", "global-claude", f"~/.claude/{rel}"))

    for candidate_path in sorted_glob(claude_home / "central-docs", "project-*.md"):
        if is_safe_scoped_file(candidate_path, claude_home, require_non_empty=True):
            found.append(
                ScanCandidate(
                    candidate_path, "agent", "legacy-project-claude-doc", "global-claude", "global-claude",
                    f"~/.claude/central-docs/{candidate_path.name}",
                )
            )
    return found + _scan_claude_skills(claude_home) + _scan_claude_hooks(claude_home)


def scan_claude_global(runtime_context: RuntimeContext | None = None) -> list[ScanCandidate]:
    """~/.claude 전역 자산을 스캔한다."""
    claude_home = (runtime_context or RuntimeContext()).claude_home
    if not claude_home.exists():
        return []
    return _scan_claude_direct_and_logs(claude_home) + _scan_claude_memories_and_extensions(claude_home)


def _classify_brain_artifact(candidate_path: Path, gemini_home: Path, project_label: str) -> ScanCandidate:
    """Antigravity 브레인 아티팩트의 관점·세부분류를 결정한다."""
    rel = normalize_unicode_nfc(candidate_path.relative_to(gemini_home).as_posix())
    is_prompt_doc = candidate_path.name in PROMPT_EXACT_NAMES or "prompt" in candidate_path.name.lower()
    is_md = candidate_path.suffix.lower() == ".md"
    category = "prompt" if is_prompt_doc else "agent"
    if is_prompt_doc:
        subcategory = "antigravity-prompt-spec" if is_md else "antigravity-prompt-meta"
    else:
        subcategory = "antigravity-brain-artifact" if is_md else "antigravity-brain-meta"
    return ScanCandidate(candidate_path, category, subcategory, project_label, "global-antigravity", f"~/.gemini/{rel}")


def _scan_antigravity_brain_dir(brain_dir: Path, gemini_home: Path, project_label: str) -> list[ScanCandidate]:
    """~/.gemini/<variant>/brain/<conv-id>/*.{md,json} 및 scratch 아티팩트를 스캔한다."""
    found: list[ScanCandidate] = []
    for conv_dir in sorted_glob(brain_dir, "*"):
        if not conv_dir.is_dir() or conv_dir.name.startswith("."):
            continue
        candidate_files = sorted_glob(conv_dir, "*") + sorted_glob(conv_dir / "scratch", "*", recursive=True)
        for candidate_path in candidate_files:
            if candidate_path.suffix.lower() in {".md", ".json"} and is_safe_scoped_file(candidate_path, gemini_home):
                found.append(_classify_brain_artifact(candidate_path, gemini_home, project_label))
    return found


def _scan_antigravity_variant(gemini_home: Path, antigravity_variant_dir: str) -> list[ScanCandidate]:
    """~/.gemini/{antigravity,antigravity-cli} 하위 설정·히스토리·브레인·스킬을 스캔한다."""
    variant_path = gemini_home / antigravity_variant_dir
    if not variant_path.is_dir():
        return []
    found: list[ScanCandidate] = []
    project_label = f"global-{antigravity_variant_dir}"

    history_jsonl_path = variant_path / "history.jsonl"
    if is_safe_scoped_file(history_jsonl_path, gemini_home):
        found.append(ScanCandidate(history_jsonl_path, "prompt", "antigravity-prompt-history", project_label, "global-antigravity", f"~/.gemini/{antigravity_variant_dir}/history.jsonl"))

    settings_json_path = variant_path / "settings.json"
    if is_safe_scoped_file(settings_json_path, gemini_home):
        found.append(ScanCandidate(settings_json_path, "agent", "antigravity-settings", project_label, "global-antigravity", f"~/.gemini/{antigravity_variant_dir}/settings.json"))

    found.extend(_scan_antigravity_brain_dir(variant_path / "brain", gemini_home, project_label))
    for candidate_path in sorted_glob(variant_path / "skills", "*", recursive=True):
        if is_safe_scoped_file(candidate_path, gemini_home) and candidate_path.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS:
            rel = normalize_unicode_nfc(candidate_path.relative_to(gemini_home).as_posix())
            found.append(ScanCandidate(candidate_path, "skill", "antigravity-skill", project_label, "global-antigravity", f"~/.gemini/{rel}"))
    return found


def scan_antigravity_global(runtime_context: RuntimeContext | None = None) -> list[ScanCandidate]:
    """~/.gemini 전역 설정·규칙·Antigravity 브레인·스킬을 스캔한다."""
    gemini_home = (runtime_context or RuntimeContext()).gemini_home
    if not gemini_home.exists():
        return []
    found: list[ScanCandidate] = []
    gemini_config_dir = gemini_home / "config"
    for candidate_path in sorted_glob(gemini_config_dir, "*.json"):
        if is_safe_scoped_file(candidate_path, gemini_home, require_non_empty=True):
            rel = normalize_unicode_nfc(candidate_path.relative_to(gemini_home).as_posix())
            found.append(ScanCandidate(candidate_path, "agent", "antigravity-config", "global-antigravity", "global-antigravity", f"~/.gemini/{rel}"))

    for candidate_path in sorted_glob(gemini_config_dir / "rules", "*", recursive=True):
        if is_safe_scoped_file(candidate_path, gemini_home, require_non_empty=True) and candidate_path.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS:
            rel = normalize_unicode_nfc(candidate_path.relative_to(gemini_home).as_posix())
            found.append(ScanCandidate(candidate_path, "agent", "antigravity-global-rule", "global-antigravity", "global-antigravity", f"~/.gemini/{rel}"))

    for variant_name in ("antigravity", "antigravity-cli"):
        found.extend(_scan_antigravity_variant(gemini_home, variant_name))
    return found


def scan_codex_global(runtime_context: RuntimeContext | None = None) -> list[ScanCandidate]:
    """~/.codex 세션 인덱스 및 커스텀 스킬을 스캔한다."""
    codex_home = (runtime_context or RuntimeContext()).codex_home
    if not codex_home.exists():
        return []
    found: list[ScanCandidate] = []
    session_index_path = codex_home / "session_index.jsonl"
    if is_safe_scoped_file(session_index_path, codex_home, require_non_empty=True):
        found.append(ScanCandidate(session_index_path, "prompt", "codex-session-index", "global-codex", "global-codex", "~/.codex/session_index.jsonl"))

    skills_dir = codex_home / "skills"
    for candidate_path in sorted_glob(skills_dir, "*", recursive=True):
        if not is_safe_scoped_file(candidate_path, codex_home, require_non_empty=True):
            continue
        if should_skip_path(candidate_path, skills_dir) or candidate_path.suffix.lower() not in ALLOWED_SKILL_HOOK_EXTS:
            continue
        rel = normalize_unicode_nfc(candidate_path.relative_to(codex_home).as_posix())
        found.append(ScanCandidate(candidate_path, "skill", "global-codex-skill", "global-codex", "global-codex", f"~/.codex/{rel}"))
    return found


def _scan_cursor_project_rules(cursor_home: Path) -> list[ScanCandidate]:
    """~/.cursor/projects/*/rules 하위 프로젝트 규칙 파일을 스캔한다."""
    found: list[ScanCandidate] = []
    for rules_dir in sorted_glob(cursor_home / "projects", "*/rules"):
        for candidate_path in sorted_glob(rules_dir, "*", recursive=True):
            if is_safe_scoped_file(candidate_path, cursor_home, require_non_empty=True) and candidate_path.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS:
                rel = normalize_unicode_nfc(candidate_path.relative_to(cursor_home).as_posix())
                found.append(ScanCandidate(candidate_path, "agent", "cursor-project-rule", "global-cursor", "global-cursor", f"~/.cursor/{rel}"))
    return found


def scan_cursor_global(runtime_context: RuntimeContext | None = None) -> list[ScanCandidate]:
    """~/.cursor 에이전트·스킬·프로젝트 규칙을 스캔한다."""
    cursor_home = (runtime_context or RuntimeContext()).cursor_home
    if not cursor_home.exists():
        return []
    found: list[ScanCandidate] = []
    for candidate_path in sorted_glob(cursor_home / "agents", "*", recursive=True):
        if is_safe_scoped_file(candidate_path, cursor_home, require_non_empty=True) and candidate_path.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS:
            rel = normalize_unicode_nfc(candidate_path.relative_to(cursor_home).as_posix())
            found.append(ScanCandidate(candidate_path, "agent", "global-cursor-agent", "global-cursor", "global-cursor", f"~/.cursor/{rel}"))

    for candidate_path in sorted_glob(cursor_home / "skills-cursor", "*/SKILL.md"):
        if is_safe_scoped_file(candidate_path, cursor_home, require_non_empty=True):
            rel = normalize_unicode_nfc(candidate_path.relative_to(cursor_home).as_posix())
            found.append(ScanCandidate(candidate_path, "skill", "global-cursor-skill", "global-cursor", "global-cursor", f"~/.cursor/{rel}"))

    found.extend(_scan_cursor_project_rules(cursor_home))
    return found


def scan_global_ai_dirs(runtime_context: RuntimeContext | None = None) -> list[ScanCandidate]:
    """Claude/Antigravity/Codex/Cursor 4대 글로벌 AI 디렉터리를 통합 스캔한다."""
    effective_context = runtime_context or RuntimeContext()
    return (
        scan_claude_global(effective_context)
        + scan_antigravity_global(effective_context)
        + scan_codex_global(effective_context)
        + scan_cursor_global(effective_context)
    )


# ======== 노트 ========
# 1 워크스페이스 외부 심링크 차단
#   설명: 내부 심링크는 원본이 직접 스캔되어 중복이고, 외부 심링크는 ~/.ssh/id_rsa 등 시크릿 탈출 경로가 된다(EC-02).
#   관련: Efficient Linux at the Command Line Ch.2, MITRE CWE-59
#   개념: 심볼릭 링크 탈출 차단, 최소 권한 스캔
