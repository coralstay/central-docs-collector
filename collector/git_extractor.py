# ---
# title: collector/git_extractor.py
# description: 워크스페이스 전체 Git 저장소 커밋 이력 추출기 (GitCommitRecord 모델·타임아웃 감사 경고·중첩 버킷 병합) (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 extract_git_commit_logs는 비타입 8-키 딕셔너리를 교차 모듈로 전달(Connascence of Meaning)하고
#   CC=13 복잡도를 초과했다. GitCommitRecord Value Object와 저장소별 단일 추출 헬퍼로 구조화한다.
#   참고 도서: 실용주의 프로그래머 ("죽은 프로그램은 거짓말을 하지 않는다" · Defense in Depth),
#   굳코드 배드코드 Ch.4 (Fail-Safe), Efficient Linux at the Command Line,
#   리팩터링 2판 (Extract Function·Replace Primitive with Object),
#   소프트웨어 아키텍처 The Hard Parts (Connascence 축소).
#   참고 표준: Git log pretty formats (%G?, %GS, trailers), MITRE CWE-78/CWE-22/CWE-59,
#   OWASP ASVS v5.0 V5.3.2, NIST SP 800-218 SSDF PW.4, ISO/IEC 25010:2023.
# [동작] 공유 WorkspaceWalkPolicy로 Git 저장소를 탐지하되 심링크 .git·경계 이탈/차단 gitdir을 차단하고,
#   gpg.*/fsmonitor/hooksPath를 비활성화한 읽기 전용 git log를 실행해 커밋 이력을 병합한다.
# [확인] test_central_docs_collector.py, test_resilience_quality.py (EC-20), test_security_round5.py (Round 5 RCE·gitdir 회귀)로 검증한다.
# [한계] 저장소당 git log 타임아웃은 기본 15초이며, 신뢰할 수 없는 저장소의 gpg 외부 프로그램 실행은 차단한다.
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from collector.classifier import WorkspaceWalkPolicy
from collector.models import GitCommitRecord
from collector.path_security import (
    is_secret_or_blocked_with_symlink,
    is_symlink_escaping_root,
)
from collector.runtime import RuntimeContext, resolve_workspace_scan_roots
from collector.text_utils import normalize_unicode_nfc

_GIT_LOG_FORMAT: str = "%x1e%h%x1f%ad%x1f%an%x1f%G?%x1f%GS%x1f%s%x1f%(trailers:only,unfold,separator= | )"
_GIT_SAFE_CONFIG_ARGS: tuple[str, ...] = (  # ---- 1
    "--no-pager",
    "-c", "core.pager=cat",
    "-c", "gpg.program=/usr/bin/false",
    "-c", "gpg.openpgp.program=/usr/bin/false",
    "-c", "gpg.ssh.program=/usr/bin/false",
    "-c", "gpg.x509.program=/usr/bin/false",
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
)


def _infer_git_repo_bucket(repo_dir: Path, scan_root: Path, prefix_override: str | None) -> str:
    """탐지된 Git 저장소 경로의 by-repo 표준 버킷명을 계산한다."""
    if prefix_override:
        return prefix_override
    try:
        relative_path = repo_dir.relative_to(scan_root)
    except ValueError:
        return normalize_unicode_nfc(repo_dir.name)
    parts = [normalize_unicode_nfc(part) for part in relative_path.parts]
    if not parts:
        return normalize_unicode_nfc(scan_root.name)
    if len(parts) >= 3 and parts[0] == "coralstay-software-factory" and parts[1] == "components":
        return f"{parts[0]}/{parts[2]}"
    if len(parts) >= 2 and parts[0] in {"freeride", "toy-project", "dev-tools"}:
        return f"{parts[0]}/{parts[1]}"
    return "/".join(parts)


def _is_safe_gitdir_file(git_entry: Path, repo_dir: Path, scan_root: Path) -> bool:
    """`.git` 파일의 `gitdir:` 대상이 scan_root 내부이며 차단/*.bak 경로가 아닌지 검증한다."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        file_descriptor = os.open(str(git_entry), flags)
        with os.fdopen(file_descriptor, "rb") as handle:
            raw_content = handle.read(4096).decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return False
    first_line = raw_content.splitlines()[0].strip() if raw_content.strip() else ""
    if not first_line.lower().startswith("gitdir:"):
        return False
    raw_target = first_line.split(":", 1)[1].strip()
    if not raw_target or "\x00" in raw_target:
        return False
    candidate_target = Path(raw_target)
    if not candidate_target.is_absolute():
        candidate_target = repo_dir / candidate_target
    if is_symlink_escaping_root(candidate_target, scan_root) or is_secret_or_blocked_with_symlink(candidate_target):
        return False
    commondir_file = candidate_target / "commondir"
    if commondir_file.is_symlink():
        return False
    if commondir_file.is_file():
        return _is_safe_commondir_file(commondir_file, candidate_target, scan_root)
    return True


def _is_safe_commondir_file(commondir_file: Path, gitdir_path: Path, scan_root: Path) -> bool:
    """worktree commondir 파일이 scan_root 내부의 안전한 경로를 가리키는지 검증한다."""
    try:
        raw_common = commondir_file.read_text(encoding="utf-8", errors="strict").strip()
    except (OSError, UnicodeDecodeError):
        return False
    if not raw_common or "\x00" in raw_common:
        return False
    common_target = Path(raw_common)
    if not common_target.is_absolute():
        common_target = gitdir_path / common_target
    return not is_symlink_escaping_root(common_target, scan_root) and not is_secret_or_blocked_with_symlink(common_target)


def _is_safe_git_repo_entry(repo_dir: Path, scan_root: Path) -> bool:
    """repo_dir의 `.git`이 심링크·경계 이탈·*.bak 격리 우회가 아닌 안전한 Git 저장소인지 검증한다."""
    if is_symlink_escaping_root(repo_dir, scan_root) or is_secret_or_blocked_with_symlink(repo_dir):
        return False
    git_entry = repo_dir / ".git"
    if git_entry.is_symlink():
        return False
    if git_entry.is_dir():
        return True
    if git_entry.is_file():
        return _is_safe_gitdir_file(git_entry, repo_dir, scan_root)
    return False


def _discover_git_repositories(
    workspace_root: Path,
    runtime_context: RuntimeContext,
) -> list[tuple[Path, str]]:
    """워크스페이스(및 기본 시 형제 github-gardenning) 하위의 모든 Git 저장소를 결정적으로 탐색한다."""
    roots_to_scan = resolve_workspace_scan_roots(workspace_root, runtime_context)

    repo_dirs: list[tuple[Path, str]] = []
    for scan_root, prefix_override in roots_to_scan:
        for root_dir, dirnames, _ in os.walk(scan_root):
            repo_dir = Path(root_dir)
            if _is_safe_git_repo_entry(repo_dir, scan_root):
                bucket = _infer_git_repo_bucket(repo_dir, scan_root, prefix_override)
                repo_dirs.append((repo_dir, bucket))
            dirnames[:] = WorkspaceWalkPolicy.filter_walk_dirs(dirnames)
    return sorted(repo_dirs, key=lambda entry: (normalize_unicode_nfc(entry[1]), normalize_unicode_nfc(str(entry[0]))))


def _parse_git_log_output(stdout_text: str, repo_dir: Path) -> list[GitCommitRecord]:
    """구분자(\x1e/\x1f) 기반 git log 출력을 GitCommitRecord 리스트로 파싱한다."""
    entries: list[GitCommitRecord] = []
    for raw_record in stdout_text.split("\x1e"):
        stripped_record = raw_record.strip()
        if not stripped_record:
            continue
        columns = stripped_record.split("\x1f")
        if len(columns) < 6:
            continue
        entries.append(
            GitCommitRecord(
                hash=columns[0].strip(),
                date=columns[1].strip(),
                author=columns[2].strip(),
                signature_status=columns[3].strip(),
                signer=columns[4].strip() if len(columns) > 4 else "",
                subject=columns[5].strip(),
                trailers=columns[6].strip() if len(columns) > 6 else "",
                repo_path=str(repo_dir),
            )
        )
    return entries


def _merge_bucket_commits(
    existing_entries: list[GitCommitRecord],
    new_entries: list[GitCommitRecord],
) -> list[GitCommitRecord]:  # ---- 2
    """동일 버킷에 속한 중첩 Git 저장소들의 커밋을 덮어쓰지 않고 중복 제거 후 날짜 역순 병합한다 (EC-20)."""
    seen_keys: set[tuple[str, str]] = set()
    merged: list[GitCommitRecord] = []
    for entry in existing_entries + new_entries:
        dedup_key = (entry.hash, entry.repo_path)
        if dedup_key not in seen_keys:
            seen_keys.add(dedup_key)
            merged.append(entry)
    merged.sort(key=lambda item: (item.date, item.hash, item.repo_path), reverse=True)
    return merged


def _extract_single_repo_commits(
    git_bin: str,
    repo_dir: Path,
    bucket: str,
    timeout_seconds: float,
    max_count: int | None,
    warnings: list[str] | None,
) -> list[GitCommitRecord]:
    """단일 Git 저장소에서 커밋 레코드를 추출하고 타임아웃 시 감사 경고를 기록한다."""
    command = [
        git_bin, "-C", str(repo_dir), *_GIT_SAFE_CONFIG_ARGS,
        "log", "--date=format:%Y-%m-%d %H:%M", f"--format={_GIT_LOG_FORMAT}",
    ]
    if max_count is not None and max_count > 0:
        command.append(f"--max-count={max_count}")
    try:
        git_result = subprocess.run(
            command, capture_output=True, text=True, check=False, timeout=timeout_seconds, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        if warnings is not None:
            warnings.append(f"Git 로그 추출 타임아웃({timeout_seconds:g}초 초과): {bucket} ({repo_dir.name})")
        return []
    except (OSError, subprocess.SubprocessError):
        return []
    if git_result.returncode != 0 or not git_result.stdout.strip():
        return []
    return _parse_git_log_output(git_result.stdout, repo_dir)


def extract_git_commit_logs(
    workspace_root: Path,
    runtime_context: RuntimeContext | None = None,
    warnings: list[str] | None = None,
    timeout_seconds: float = 15.0,
    max_count: int | None = None,
) -> dict[str, list[GitCommitRecord]]:
    """워크스페이스 전체 Git 저장소의 수동·AI 커밋 이력을 GitCommitRecord 맵으로 추출한다."""
    git_bin = shutil.which("git")
    if not git_bin:
        return {}

    effective_context = runtime_context or RuntimeContext()
    commits_by_repo: dict[str, list[GitCommitRecord]] = {}
    for repo_dir, bucket in _discover_git_repositories(workspace_root, effective_context):
        entries = _extract_single_repo_commits(git_bin, repo_dir, bucket, timeout_seconds, max_count, warnings)
        if not entries:
            continue
        if bucket in commits_by_repo:
            commits_by_repo[bucket] = _merge_bucket_commits(commits_by_repo[bucket], entries)
        else:
            commits_by_repo[bucket] = entries
    return commits_by_repo


# ======== 노트 ========
# 1 저장소 로컬 .git/config RCE(gpg.program·fsmonitor·hooksPath) 및 .git/gitdir 탈출 차단
#   설명: --format의 %G?/%GS는 저장소 로컬 gpg.program을 실행해 임의 명령 실행(CWE-78)이 가능하다.
#     -c gpg*.program=/usr/bin/false, core.fsmonitor=false, core.hooksPath=/dev/null을 강제 주입하고
#     .git 심링크 및 scan_root 외부/*.bak을 가리키는 gitdir 파일을 거부한다.
#   관련: MITRE CWE-78/CWE-22/CWE-59, OWASP ASVS v5.0 V5.3.2, NIST SP 800-218 SSDF PW.4
#   개념: 심층 방어(Defense in Depth), Fail-Safe 경계 검증
# 2 중첩 Git 저장소 버킷 병합 및 타임아웃 감사
#   설명: 기존 commits_by_repo[bucket] = entries는 동일 버킷 내 하위 Git 저장소 커밋을 무음 덮어쓰기했고,
#     15초 타임아웃 시 감사 경고 없이 0건으로 드롭했다(EC-20).
#   관련: 실용주의 프로그래머 ("죽은 프로그램은 거짓말을 하지 않는다")
#   개념: 중첩 저장소 병합, 명시적 타임아웃 경고
