# ---
# title: collector/buckets.py
# description: 저장소 버킷 귀속(~/githubs·github-gardenning·Claude 메모리), Path Traversal 방어, known_repos SSOT (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 classifier.py가 파일 분류 규칙 체인과 저장소 버킷 해석을 함께 담아 450줄 한도를 위협했고,
#   pipeline.py와 writers/by_repo.py에 known_repos 구축이 중복되어 sanitize_bucket_path 드리프트가 발생했다.
#   또한 github-gardenning 접두사 매칭이 ~/ 만 지원해 절대경로(/Users/coralstay, /home/coralstay, home_dir)가
#   _global로 오분류되는 결함이 있어 순수 L1 버킷 전담 모듈로 응집한다.
#   참고 도서: 리팩터링 2판 Ch.3·7 (Duplicated Code 제거·Extract Module), 클린 소프트웨어 Ch.8 (SRP),
#   소프트웨어 아키텍처 The Hard Parts (SSOT·Connascence 축소), 만들면서 배우는 클린아키텍처 Ch.2-4.
#   참고 표준: CWE-22 (Path Traversal), ISO/IEC 25010:2023 (Modularity), dev-toolchain decision-26.
# [동작] sanitize_bucket_path, build_known_repos(SSOT), resolve_repo_bucket을 OS/Path.home() 부작용 없는
#   순수 함수로 제공하며 ~/·명시 home_dir·/Users/coralstay·/home/coralstay 접두사를 일관 처리한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (github-gardenning 전 접두사·known_repos 일치)로 검증한다.
# [한계] 실행 호스트 홈 디렉터리(home_dir)는 L2/L3 어댑터가 명시 주입해야 로컬 사용자 절대경로가 매칭된다.
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from collector.config import LEGACY_PROJECT_ALIASES
from collector.models import CollectedItem
from collector.paths import SIBLING_WORKSPACE_NAME
from collector.text_utils import is_safe_single_filename, normalize_unicode_nfc


def _home_base_prefixes(home_dir: Path | None) -> tuple[str, ...]:
    """~/, 명시 home_dir, /Users/coralstay, /home/coralstay 기본 홈 접두사 튜플을 반환한다."""
    bases: list[str] = ["~"]
    if home_dir is not None:
        home_str = normalize_unicode_nfc(str(home_dir)).rstrip("/")
        if home_str and home_str not in bases:
            bases.append(home_str)
    for canonical in ("/Users/coralstay", "/home/coralstay"):
        if canonical not in bases:
            bases.append(canonical)
    return tuple(bases)


def _resolve_bucket_from_subpath(sub_path: str, known_repos: set[str]) -> str | None:
    """워크스페이스 하위 상대 경로 문자열에서 알려진 저장소 버킷 또는 레거시 별칭을 매칭한다."""
    parts = [part for part in sub_path.strip("/").split("/") if part]
    if len(parts) >= 3 and parts[0] == "coralstay-software-factory" and parts[1] == "components":
        candidate_bucket = f"{parts[0]}/{parts[2]}"
        if candidate_bucket in known_repos:
            return candidate_bucket
    for depth in range(min(3, len(parts)), 0, -1):
        candidate_bucket = "/".join(parts[:depth])
        if candidate_bucket in known_repos:
            return candidate_bucket
    if parts and parts[0] in LEGACY_PROJECT_ALIASES:
        return LEGACY_PROJECT_ALIASES[parts[0]]
    return None


def _match_workspace_prefix_bucket(
    normalized_project: str,
    known_repos: set[str],
    home_dir: Path | None = None,
) -> str | None:
    """~/githubs/, ~/github-gardenning 및 OS 홈 절대경로 접두사에서 저장소 버킷을 추출한다."""
    for base in _home_base_prefixes(home_dir):
        sibling_base = f"{base}/{SIBLING_WORKSPACE_NAME}"
        if normalized_project == sibling_base or normalized_project.startswith(sibling_base + "/"):
            return SIBLING_WORKSPACE_NAME
        workspace_prefix = f"{base}/githubs/"
        if normalized_project.startswith(workspace_prefix):
            matched = _resolve_bucket_from_subpath(normalized_project[len(workspace_prefix):], known_repos)
            if matched is not None:
                return matched
    return None


def _match_claude_memory_bucket(display_rel_path: str, known_repos: set[str]) -> str | None:
    """~/.claude/projects/<encoded-dir>/memory/... 경로를 해당 저장소 버킷에 귀속한다."""
    normalized_rel = normalize_unicode_nfc(display_rel_path)
    if "/projects/" not in normalized_rel or "/memory/" not in normalized_rel:
        return None
    encoded_project_segment = normalized_rel.split("/projects/", 1)[1].split("/memory/", 1)[0]
    encoded_segment_lower = encoded_project_segment.lower()
    for repo in sorted(known_repos, key=len, reverse=True):
        repo_token = repo.replace("/", "-").replace("_", "-").lower()
        component_token = repo.replace("/", "-components-").replace("_", "-").lower()
        if (
            encoded_segment_lower.endswith(("-" + repo_token, "-" + component_token))
            or encoded_segment_lower == repo_token
        ):
            return repo
    for alias, target_repo in sorted(LEGACY_PROJECT_ALIASES.items(), key=lambda entry: len(entry[0]), reverse=True):
        alias_token = alias.replace("_", "-").lower()
        if encoded_segment_lower.endswith("-" + alias_token) or encoded_segment_lower == alias_token:
            return target_repo
    return None


def sanitize_bucket_path(bucket: str) -> str:  # ---- 1
    """저장소 버킷 경로에서 '..' 또는 비정상 세그먼트를 제거해 by-repo/ 탈출을 차단한다 (EC-04)."""
    safe_parts = [part for part in bucket.split("/") if is_safe_single_filename(part)]
    return "/".join(safe_parts) if safe_parts else "_global"


def build_known_repos(  # ---- 2
    items: Sequence[CollectedItem],
    commits_by_repo: Mapping[str, object] | None = None,
) -> set[str]:
    """수집 항목과 커밋 맵에서 sanitize_bucket_path()가 1회 적용된 단일 known_repos 집합을 구축한다 (SSOT)."""
    known_repos = {
        sanitize_bucket_path(item.project)
        for item in items
        if item.origin_scope == "workspace" and item.project and not item.project.startswith("global-")
    }
    if commits_by_repo:
        known_repos |= {sanitize_bucket_path(repo_key) for repo_key in commits_by_repo}
    return known_repos


def resolve_repo_bucket(
    project: str,
    display_rel_path: str,
    known_repos: set[str],
    home_dir: Path | None = None,
) -> str:
    """수집 항목·프롬프트·세션의 프로젝트 경로를 by-repo/<저장소> 표준 버킷으로 정규화한다."""
    normalized_project = normalize_unicode_nfc(project).strip()
    if normalized_project in known_repos:
        return normalized_project

    prefix_bucket = _match_workspace_prefix_bucket(normalized_project, known_repos, home_dir=home_dir)
    if prefix_bucket is not None:
        return prefix_bucket

    memory_bucket = _match_claude_memory_bucket(display_rel_path, known_repos)
    if memory_bucket is not None:
        return memory_bucket

    tail = normalized_project.rstrip("/").rsplit("/", 1)[-1]
    if tail in LEGACY_PROJECT_ALIASES:
        return LEGACY_PROJECT_ALIASES[tail]
    return "_global"


# ======== 노트 ========
# 1 저장소 버킷 Path Traversal(CWE-22) 방어
#   설명: 세그먼트 단위로 is_safe_single_filename()을 적용해 '..', '.', NUL, 역슬래시 등
#     by-repo/ 경계를 벗어나는 조작 버킷 경로를 제거하고 빈 결과는 '_global'로 폴백한다(EC-04).
#   관련: CWE-22, Code Complete 2 Ch.8, test_advanced_quality.py
#   개념: Path Traversal 방어, 안전 기본값(Fail-Safe)
# 2 known_repos 단일 진실 공급원(SSOT)
#   설명: pipeline.py와 writers/by_repo.py에 중복돼 있던 known_repos 조립을 단일 함수로 수렴하고
#     모든 저장소·커밋 키에 sanitize_bucket_path()를 일관 적용해 버킷 드리프트를 차단한다.
#   관련: 리팩터링 2판 Ch.3, 소프트웨어 아키텍처 The Hard Parts, test_advanced_quality.py
#   개념: SSOT, DRY, 버킷 정규화 일관성
