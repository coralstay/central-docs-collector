# ---
# title: collector/classifier.py
# description: 6대 관점 워크스페이스 파일 분류기(Strategy 체인), 공유 디렉터리 프루닝 정책, L0~L4 계층·저장소 버킷 귀속기 (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 거대 분기 분류기의 높은 순환복잡도(CC > 12), classify_workspace_path_pure와 WorkspaceWalkPolicy 간
#   제외 디렉터리(node_modules/.git/cmake-build-*) 드리프트, github-gardenning 버킷 접두사 드리프트,
#   known_repos 버킷 정화 중복 드리프트, 매직 튜플 센티넬, L1 순수 계층의 Path.home()/테스트 파일명 결합을
#   순수 테이블·정책 위임으로 해소한다.
#   참고 도서: 리팩터링 2판 Ch.10 (Decompose Conditional·Replace Conditional with Polymorphism),
#   오브젝트 Ch.2·5 (역할과 책임·높은 응집도), 클린 소프트웨어 Ch.9 (OCP),
#   만들면서 배우는 클린아키텍처 Ch.2-4, 소프트웨어 아키텍처 The Hard Parts (Connascence 제거·SSOT).
#   참고 표준: PEP 544 (Protocol), ISO/IEC 25010:2023, dev-toolchain decision-26.
# [동작] WorkspaceWalkPolicy 단일 정책으로 디렉터리 제외를 판별한 뒤 7개 저복잡도 규칙 체인으로
#   (category, subcategory)를 결정하고, 버킷 귀속·known_repos SSOT·L0~L4 계층 분류를 순수 함수로 제공한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (정책 일치·버킷 정화·CC<=12 피트니스)로 검증한다.
# [한계] 파일 존재 여부(is_file), 심볼릭 링크 해석, 수집기 자기 경로 식별은 L2 path_security.py와 L3 scanners.py가 담당한다.
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from collector.buckets import (  # noqa: F401
    build_known_repos,
    resolve_repo_bucket,
    sanitize_bucket_path,
)
from collector.config import (
    AGENT_EXACT_NAMES,
    ALLOWED_SKILL_HOOK_EXTS,
    DESIGN_CONFIG_NAMES,
    DESIGN_DOC_NAMES,
    EXCLUDED_DIR_NAMES,
    EXTERNAL_NOISE_DIRS,
    L1_DECISION_SUBCATS,
    OPS_SEC_EXACT_NAMES,
    PROMPT_EXACT_NAMES,
    SECURITY_POLICY_NAMES,
    WORKSPACE_DOC_EXTENSIONS,
)
from collector.redaction import is_secret_or_blocked_path
from collector.text_utils import normalize_unicode_nfc

_L0_SUBCATS: frozenset[str] = frozenset({
    "antigravity-global-rule", "antigravity-config", "antigravity-settings",
    "global-claude-doc", "global-claude-config",
    "agent-rule", "cursor-project-rule", "security-policy", "ci-workflow",
    "repo-governance", "slo-spec", "hook-config-watch", "collector-script", "ops-config",
})
_L1_SUBCATS: frozenset[str] = L1_DECISION_SUBCATS | frozenset({
    "agent-doc", "agent-config", "claude-setting", "agent-customization",
    "legacy-project-claude-doc", "claude-chub-doc", "workspace-manifest",
})
_L2_SUBCATS: frozenset[str] = frozenset({"global-cursor-agent"})
_L3_EXTRA_SUBCATS: frozenset[str] = frozenset({
    "claude-plan", "antigravity-brain-artifact", "antigravity-brain-meta",
    "backlog-task", "backlog-draft", "backlog-milestone", "backlog-index", "backlog-config",
})
_L4_SUBCATS: frozenset[str] = frozenset({
    "dead-end-registry", "bounty-board", "hook-nerf-receipts", "dead-rules-audit",
    "daily-standup-log", "session-recap-archive", "codex-session-index",
    "hook-pipeline-log", "context-hogs-log", "git-commit-log",
})
_AGENT_CUSTOM_DIRS: frozenset[str] = frozenset({".agent", ".agents", ".gemini", ".cursor"})
_CLAUDE_SETTING_FILES: frozenset[str] = frozenset({"settings.json", "settings.local.json", "CLAUDE.md"})
_GITHUB_GOVERNANCE_FILES: frozenset[str] = frozenset({
    "PULL_REQUEST_TEMPLATE.md", "dependabot.yml", "dependabot.yaml", "labeler.yml",
})
_DESIGN_DIAGRAM_EXTS: frozenset[str] = frozenset({".md", ".dot", ".mmd", ".gv", ".puml", ".json"})
_YAML_EXTS: frozenset[str] = frozenset({".yml", ".yaml"})
_DESIGN_FALLBACK_DIRS: frozenset[str] = frozenset({"docs", "context", "SQL-docs", "diagrams", "specs", "policy"})


class _StopClassificationSentinel:  # ---- 1
    """후속 분류 규칙 평가를 명시적으로 중단하고 제외(None)를 확정하는 타입 안전 센티넬."""


_STOP_CLASSIFICATION = _StopClassificationSentinel()


@dataclass(frozen=True)
class FileClassificationContext:
    """분류 규칙 함수에 전달되는 정규화 파일 메타데이터 Value Object."""

    path: Path
    relative_parts: tuple[str, ...]
    filename: str
    lower_name: str
    file_extension: str
    include_tasks: bool
    is_self_script: bool


if TYPE_CHECKING:
    RuleVerdict = tuple[str, str] | _StopClassificationSentinel | None
    RuleHandler = Callable[[FileClassificationContext], RuleVerdict]


class WorkspaceWalkPolicy:  # ---- 2
    """워크스페이스 스캔·분류기·Git 탐색·커버리지 감사가 공유하는 단일 디렉터리 프루닝 정책 (DRY SSOT)."""

    @staticmethod
    def is_hard_excluded_dir(dirname: str) -> bool:
        """빌드 산출물, worktree, *.bak 폴더처럼 어떤 탐색에서도 진입하지 않을 디렉터리인지 판별한다."""
        lower_dir = dirname.lower()
        return (
            dirname in EXCLUDED_DIR_NAMES
            or dirname == "worktrees"
            or dirname.endswith("-wt")
            or dirname.startswith("cmake-build-")
            or lower_dir.endswith(".bak")
            or ".bak." in lower_dir
        )

    @staticmethod
    def is_external_noise_dir(dirname: str, in_sample_dir: bool = False, include_local: bool = False) -> bool:
        """서적 예제·외부 오픈소스 클론·스크래핑 산출물 디렉터리인지 판별한다."""
        if dirname in EXTERNAL_NOISE_DIRS:
            return True
        if include_local and dirname in {"content_data", "local"}:
            return True
        return in_sample_dir and dirname == "pages"

    @classmethod
    def is_excluded_relative_parts(cls, relative_parts: tuple[str, ...]) -> bool:
        """파일의 상위 디렉터리 세그먼트 중 하드 제외·외부 노이즈·스크래핑 경로 포함 여부를 판별한다."""
        dir_parts = relative_parts[:-1]
        in_sample = "sample" in dir_parts
        for part in dir_parts:
            if cls.is_hard_excluded_dir(part):
                return True
            if cls.is_external_noise_dir(part, in_sample_dir=in_sample, include_local=False) or part == "content_data":
                return True
        return False

    @classmethod
    def filter_walk_dirs(cls, dirnames: list[str]) -> list[str]:
        """scan_workspace 및 extract_git_commit_logs용 결정적 정렬 프루닝 디렉터리 목록을 반환한다."""
        kept = [
            dirname
            for dirname in dirnames
            if not cls.is_hard_excluded_dir(dirname) and dirname not in EXTERNAL_NOISE_DIRS
        ]
        return sorted(kept, key=lambda name: (normalize_unicode_nfc(name), name))


def should_skip_path(path: Path, root: Path) -> bool:
    """상위 디렉터리 중 EXCLUDED_DIR_NAMES 또는 cmake-build-* 포함 여부를 판별한다."""
    try:
        relative_parts = path.relative_to(root).parts
    except ValueError:
        relative_parts = path.parts
    return any(part in EXCLUDED_DIR_NAMES or part.startswith("cmake-build-") for part in relative_parts[:-1])


def _rule_self_and_prompt(context: FileClassificationContext) -> RuleVerdict:
    """규칙 0~1: 수집기 스크립트 보존 및 프롬프트 명세 문서 분류."""
    if context.is_self_script:
        return ("ops-sec", "collector-script")
    if context.filename in PROMPT_EXACT_NAMES or ("prompt" in context.lower_name and context.file_extension == ".md"):
        return ("prompt", "prompt-spec")
    return None


def _classify_backlog_markdown(context: FileClassificationContext) -> RuleVerdict:
    """backlog/ 하위 마크다운(.md) 파일의 세부 분류를 결정한다."""
    parts = context.relative_parts
    if "decisions" in parts:
        return ("decision", "decision-index" if context.lower_name == "readme.md" else "backlog-decision")
    if "docs" in parts:
        is_decision_doc = "결정" in context.filename or "decision" in context.lower_name
        return ("decision", "architecture-decision") if is_decision_doc else ("design", "backlog-doc")
    if "drafts" in parts:
        return ("decision", "backlog-draft")
    if "milestones" in parts:
        return ("decision", "backlog-milestone")
    if "tasks" in parts or "completed" in parts:
        return ("decision", "backlog-task") if context.include_tasks else _STOP_CLASSIFICATION
    return ("decision", "backlog-index")


def _rule_backlog(context: FileClassificationContext) -> RuleVerdict:
    """규칙 2a: backlog/ 디렉터리 하위 의사결정·문서·초안·마일스톤·태스크 분류."""
    if "backlog" not in context.relative_parts:
        return None
    if context.filename in {"config.yml", "config.yaml"}:
        return ("decision", "backlog-config")
    if context.file_extension == ".md":
        return _classify_backlog_markdown(context)
    return _STOP_CLASSIFICATION


def _rule_decisions(context: FileClassificationContext) -> RuleVerdict:
    """규칙 2b: ADR, 아키텍처 설계 결정, Lesson-and-learn 문서 분류."""
    parts = context.relative_parts
    file_extension = context.file_extension
    if any(part in {"decisions", "adr", "adrs"} for part in parts) and file_extension in {
        ".md", ".yaml", ".yml", ".json",
    }:
        return ("decision", "adr")
    if "설계-결정" in context.filename or ("decision" in context.lower_name and file_extension == ".md"):
        return ("decision", "architecture-decision")
    if context.lower_name == "lesson-and-learn.md":
        return ("decision", "lesson-learned")
    return None


def _classify_claude_dir(context: FileClassificationContext) -> RuleVerdict:
    """프로젝트 내 .claude/ 디렉터리 하위 커맨드·스킬·설정 파일을 분류한다."""
    parts = context.relative_parts
    is_allowed_extension = context.file_extension in ALLOWED_SKILL_HOOK_EXTS
    if "commands" in parts and is_allowed_extension:
        return ("skill", "claude-command")
    if "skills" in parts and is_allowed_extension:
        return ("skill", "claude-skill")
    if context.filename in _CLAUDE_SETTING_FILES:
        return ("agent", "claude-setting")
    return _STOP_CLASSIFICATION


def _classify_agent_custom_dir(context: FileClassificationContext) -> RuleVerdict:
    """.agent/.agents/.gemini/.cursor 디렉터리 하위 스킬·규칙·커스터마이징 파일을 분류한다."""
    if context.file_extension not in ALLOWED_SKILL_HOOK_EXTS:
        return None
    if "skills" in context.relative_parts:
        return ("skill", "agent-skill")
    if "rules" in context.relative_parts:
        return ("agent", "agent-rule")
    return ("agent", "agent-customization")


def _classify_project_hook(context: FileClassificationContext) -> RuleVerdict:
    """프로젝트 hooks/ 디렉터리 하위 실행 훅 스크립트를 분류한다."""
    parts = context.relative_parts
    if "src" in parts or "frontend" in parts or context.filename.startswith("test_"):
        return _STOP_CLASSIFICATION
    if context.file_extension in ALLOWED_SKILL_HOOK_EXTS or context.path.suffix == "":
        return ("skill", "project-hook")
    return None


def _rule_agent_and_hooks(context: FileClassificationContext) -> RuleVerdict:
    """규칙 3~4: AI 에이전트 지침, .claude/.agents/.gemini/.cursor 규칙·스킬, 프로젝트 훅 분류."""
    if context.filename in AGENT_EXACT_NAMES:
        return ("agent", "agent-doc" if context.file_extension == ".md" else "agent-config")
    if ".claude" in context.relative_parts:
        return _classify_claude_dir(context)
    if any(part in _AGENT_CUSTOM_DIRS for part in context.relative_parts):
        verdict = _classify_agent_custom_dir(context)
        if verdict is not None:
            return verdict
    if "hooks" in context.relative_parts:
        return _classify_project_hook(context)
    return None


def _classify_design_dir(context: FileClassificationContext) -> RuleVerdict:
    """design/ 또는 diagrams/ 디렉터리 하위 문서·다이어그램 파일을 분류한다."""
    if context.file_extension in _DESIGN_DIAGRAM_EXTS:
        return ("design", "design-doc" if context.file_extension == ".md" else "design-diagram-spec")
    return _STOP_CLASSIFICATION


def _is_doctree_yaml_config(context: FileClassificationContext) -> bool:
    """doctree 하위 config/*.yaml 구현 컨벤션 파일인지 판별한다."""
    return (
        "config" in context.relative_parts
        and "doctree" in context.relative_parts
        and context.file_extension in _YAML_EXTS
    )


def _rule_design(context: FileClassificationContext) -> RuleVerdict:
    """규칙 5: 설계 문서, 다이어그램, TLA+ 정형 명세, 구현 컨벤션 분류."""
    parts = context.relative_parts
    file_extension = context.file_extension
    if "design" in parts or "diagrams" in parts:
        return _classify_design_dir(context)
    if "specs" in parts and file_extension in {".tla", ".cfg"}:
        return ("design", "formal-spec")
    if context.filename in DESIGN_DOC_NAMES:
        return ("design", "architecture-doc")
    if context.filename in DESIGN_CONFIG_NAMES or _is_doctree_yaml_config(context):
        return ("design", "impl-convention")
    if context.filename == "snippets_registry.json" and "tips" in parts:
        return ("design", "engineering-tip")
    return ("design", "design-doc") if "docs" in parts and file_extension == ".json" else None


def _classify_github_dir(context: FileClassificationContext) -> RuleVerdict:
    """.github/ 하위 워크플로 및 저장소 거버넌스 파일을 분류한다."""
    if "workflows" in context.relative_parts and context.file_extension in _YAML_EXTS:
        return ("ops-sec", "ci-workflow")
    if context.filename in _GITHUB_GOVERNANCE_FILES:
        return ("ops-sec", "repo-governance")
    return _STOP_CLASSIFICATION


def _is_ops_yaml_file(context: FileClassificationContext) -> bool:
    """docker-compose.*, infracost*, deploy/**/k8s YAML 운영 설정 파일인지 판별한다."""
    if context.file_extension not in _YAML_EXTS:
        return False
    if context.lower_name.startswith(("docker-compose.", "infracost")):
        return True
    return "deploy" in context.relative_parts and "k8s" in context.relative_parts


def _rule_ops_and_security(context: FileClassificationContext) -> RuleVerdict:
    """규칙 6: .github 워크플로·보안 정책·인프라/컨테이너·SLO 분류."""
    if ".github" in context.relative_parts:
        return _classify_github_dir(context)
    if "workspace" in context.relative_parts and context.file_extension == ".tsv":
        return ("ops-sec", "workspace-manifest")
    if "policy" in context.relative_parts and context.file_extension == ".rego":
        return ("ops-sec", "security-policy")
    if context.filename in OPS_SEC_EXACT_NAMES:
        return ("ops-sec", "security-policy" if context.filename in SECURITY_POLICY_NAMES else "ops-config")
    if _is_ops_yaml_file(context):
        return ("ops-sec", "ops-config")
    if context.lower_name == "slo.md":
        return ("ops-sec", "slo-spec")
    return None


def _rule_fallback_workspace_doc(context: FileClassificationContext) -> RuleVerdict:
    """규칙 7: WORKSPACE_DOC_EXTENSIONS(.md/.markdown/.adoc/.rst/.org) 전수 분류 (EC-28 SSOT)."""
    if context.file_extension not in WORKSPACE_DOC_EXTENSIONS:
        return None
    if context.path.stem.lower() == "readme":
        return ("design", "project-readme")
    if "tips" in context.relative_parts:
        return ("design", "engineering-tip")
    if any(part in _DESIGN_FALLBACK_DIRS for part in context.relative_parts):
        return ("design", "design-doc")
    return ("design", "workspace-doc")


_CLASSIFICATION_RULES: tuple[RuleHandler, ...] = (
    _rule_self_and_prompt,
    _rule_backlog,
    _rule_decisions,
    _rule_agent_and_hooks,
    _rule_design,
    _rule_ops_and_security,
    _rule_fallback_workspace_doc,
)


def classify_workspace_path_pure(  # ---- 3
    path: Path,
    workspace_root: Path,
    include_tasks: bool = True,
    is_self_script: bool = False,
) -> tuple[str, str] | None:
    """순수 경로 메타데이터로 워크스페이스 파일을 6대 관점 (category, subcategory)로 분류한다."""
    if is_secret_or_blocked_path(path):
        return None
    try:
        relative_path = path.relative_to(workspace_root)
    except ValueError:
        return None

    parts = tuple(normalize_unicode_nfc(part) for part in relative_path.parts)
    if WorkspaceWalkPolicy.is_excluded_relative_parts(parts):
        return None

    filename = normalize_unicode_nfc(path.name)
    context = FileClassificationContext(
        path=path,
        relative_parts=parts,
        filename=filename,
        lower_name=filename.lower(),
        file_extension=path.suffix.lower(),
        include_tasks=include_tasks,
        is_self_script=is_self_script,
    )
    for rule_handler in _CLASSIFICATION_RULES:
        verdict = rule_handler(context)
        if verdict is None:
            continue
        return None if isinstance(verdict, _StopClassificationSentinel) else verdict
    return None


def classify_hierarchy_layer(category: str, subcategory: str, display_rel_path: str = "") -> str:
    """수집 항목의 관점·세부분류를 L0~L4 프롬프트·컨텍스트 계층 코드로 매핑한다."""
    if subcategory in _L0_SUBCATS:
        return "L0-system-policy"
    if subcategory in _L4_SUBCATS:
        return "L4-execution-trace"
    if category == "skill" or subcategory in _L2_SUBCATS:
        return "L2-skills-tools"
    if subcategory in _L1_SUBCATS or category == "design":
        return "L1-repo-context"
    if category == "prompt" or subcategory in _L3_EXTRA_SUBCATS:
        return "L3-intent-prompts"
    if "rules" in normalize_unicode_nfc(display_rel_path).lower():
        return "L0-system-policy"
    return "L4-execution-trace"


# ======== 노트 ========
# 1 타입 안전 분류 중단 센티넬
#   설명: 기존 _STOP_CLASSIFICATION = ("__STOP__", "") 매직 튜플을 전용 타입 인스턴스로 교체해
#     Connascence of Meaning을 제거하고 타입 체커 안전성을 높였다.
#   관련: 소프트웨어 아키텍처 The Hard Parts, 리팩터링 2판
#   개념: 센티넬 타입, Connascence of Meaning 제거
# 2 디렉터리 프루닝 정책 단일 진실 공급원
#   설명: scan_workspace, classify_workspace_path_pure, extract_git_commit_logs, audit가
#     모두 WorkspaceWalkPolicy 단일 정책을 공유해 node_modules/.git/cmake-build-* 드리프트를 제거했다.
#   관련: 실용주의 프로그래머 (DRY), 소프트웨어 아키텍처 The Hard Parts
#   개념: SSOT, DRY
# 3 Strategy 규칙 체인 기반 저복잡도 분류기
#   설명: 모든 규칙 핸들러의 순환복잡도(CC)를 10 이하, 중첩 깊이를 2단 이하로 유지한다.
#   관련: 리팩터링 2판 Ch.10, 오브젝트 Ch.2·5, 클린 소프트웨어 Ch.9
#   개념: Strategy 패턴, OCP, 복잡도 통제
