# ---
# title: collector/path_security.py
# description: REPO_ROOT 자기경로 식별, 심링크 탈출·시크릿·타겟쓰기경계 차단, O_NOFOLLOW 읽기, umask·권한모드 계산 공유 보안 가드 (L2 Infra)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 is_collector_self_path()가 파일명(basename)만으로 test_advanced_quality.py 등을 판별해
#   타 저장소 15곳의 테스트 파일이 collector-script로 오분류되고 공개 정화가 우회(CWE-200)되는 치명 결함이 있었다.
#   또한 중첩 디렉터리 심링크를 통한 타겟 외부 쓰기(CWE-59/CWE-22), 하드코딩 0644 권한의 umask 077/0600 위반(CWE-732),
#   O_NOFOLLOW 없는 파일 읽기가 여러 모듈에 산재했다. 공통 L2 보안 가드로 일괄 수렴한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (Connascence of Name vs Identity),
#   만들면서 배우는 클린아키텍처 (경계 신뢰성), 굳코드 배드코드 Ch.4 (Fail-Safe),
#   Code Complete 2 Ch.8 (방어적 경계), 실용주의 프로그래머 (DRY).
#   참고 표준: MITRE CWE-22/CWE-59/CWE-61/CWE-200/CWE-367/CWE-732, OWASP ASVS v5.0 V5.3.2/V14/V15.4.2,
#   POSIX.1-2024 open(2) O_NOFOLLOW, NIST SP 800-218 (SSDF PW.4), ISO/IEC 25010:2023 Security.
# [동작] REPO_ROOT 자기경로 판별, 심링크 타겟·조상 검증, 타겟 루트 쓰기 경계(ensure_safe_dir_under_root·scoped_write_security),
#   umask/원본 권한 상한/비정화 0600 모드 계산, O_NOFOLLOW 텍스트 읽기, NFC 정렬 glob을 제공한다.
# [확인] test_central_docs_collector.py, test_unit_security_and_io.py, test_advanced_quality.py, test_security_round5.py로 검증한다.
# [한계] 경로·심링크·권한 가드만 담당하며 실제 원자 쓰기와 내용 정화는 filesystem.py·redaction.py가 수행한다.
from __future__ import annotations

import contextlib
import contextvars
import os
import stat
import threading
from collections.abc import Iterator
from pathlib import Path

from collector.env_paths import COLLECTOR_PACKAGE_DIR, ENTRYPOINT_SCRIPT, REPO_ROOT
from collector.redaction import is_secret_or_blocked_path
from collector.text_utils import is_safe_single_filename, normalize_unicode_nfc

_ACTIVE_WRITE_ROOT: contextvars.ContextVar[Path | None] = contextvars.ContextVar("cdc_active_write_root", default=None)
_ACTIVE_FILE_MODE_MASK: contextvars.ContextVar[int | None] = contextvars.ContextVar("cdc_active_file_mode_mask", default=None)
_UMASK_LOCK = threading.Lock()


def is_collector_self_path(resolved_path: Path) -> bool:  # ---- 1
    """resolved 경로가 현재 수집기 저장소(REPO_ROOT) 내부의 자기 스크립트·패키지·테스트 파일인지 엄격히 판별한다."""
    if resolved_path == ENTRYPOINT_SCRIPT:
        return True
    try:
        if resolved_path.is_relative_to(COLLECTOR_PACKAGE_DIR) and resolved_path.suffix == ".py":
            return True
        if resolved_path.parent == REPO_ROOT and resolved_path.name.startswith("test_") and resolved_path.suffix == ".py":
            return True
    except ValueError:
        return False
    return False


def is_secret_or_blocked_with_symlink(path: Path) -> bool:  # ---- 2
    """경로 자체와 상위 디렉터리를 포함한 심볼릭 링크 최종 대상 모두에 시크릿·차단 필터를 적용한다 (EC-02)."""
    if is_secret_or_blocked_path(path):
        return True
    try:
        resolved_target = path.resolve(strict=path.is_symlink())
    except (OSError, RuntimeError):
        return True
    return is_secret_or_blocked_path(resolved_target)


def is_symlink_escaping_root(path: Path, allowed_root: Path) -> bool:
    """경로 또는 상위 심볼릭 링크가 깨졌거나, 순환하거나, 허용 루트 외부를 가리키거나, 차단 대상이면 True를 반환한다."""
    try:
        resolved_target = path.resolve(strict=path.is_symlink())
        resolved_root = allowed_root.resolve()
    except (OSError, RuntimeError):
        return True
    if is_secret_or_blocked_path(resolved_target):
        return True
    return not resolved_target.is_relative_to(resolved_root)


def sorted_glob(base_dir: Path, pattern: str, recursive: bool = False) -> list[Path]:
    """디렉터리 glob/rglob 결과를 NFC 기준 결정적 순서로 반환한다 (OSError 시 빈 리스트, DRY SSOT)."""
    if not base_dir.is_dir():
        return []
    try:
        raw_paths = base_dir.rglob(pattern) if recursive else base_dir.glob(pattern)
        return sorted(raw_paths, key=lambda path_obj: (normalize_unicode_nfc(str(path_obj)), str(path_obj)))
    except OSError:
        return []


def is_safe_scoped_file(candidate_path: Path, allowed_root: Path, require_non_empty: bool = False) -> bool:
    """허용 루트 내부의 파일이 외부 탈출 심링크·시크릿·차단 대상이 아닌 정상 일반 파일인지 검증한다."""
    if is_symlink_escaping_root(candidate_path, allowed_root):
        return False
    if is_secret_or_blocked_with_symlink(candidate_path):
        return False
    try:
        if not candidate_path.is_file():
            return False
        if require_non_empty and candidate_path.stat().st_size <= 0:
            return False
    except OSError:
        return False
    return True


def _read_process_umask() -> int:
    """현재 프로세스 umask를 제한적 임시 설정(0077) 후 즉시 복원해 스레드 안전하게 조회한다."""
    with _UMASK_LOCK:
        current_umask = os.umask(0o077)
        os.umask(current_umask)
    return current_umask


def resolve_atomic_file_mode(mode: int | None = None, source_mode: int | None = None) -> int:  # ---- 3
    """프로세스 umask, 활성 보안 모드(--no-sanitize 0600), 원본 권한 상한을 반영한 파일 모드를 계산한다."""
    umask_mode = 0o666 & ~_read_process_umask()
    active_mode_mask = _ACTIVE_FILE_MODE_MASK.get()
    if mode is not None:
        target_mode = mode & 0o777
    elif active_mode_mask is not None:
        target_mode = active_mode_mask & umask_mode
    else:
        target_mode = umask_mode
    if source_mode is not None:
        capped_source = (stat.S_IMODE(source_mode) | 0o200) & 0o666
        target_mode &= capped_source
    return target_mode


@contextlib.contextmanager
def scoped_write_security(
    target_root: Path | None = None,
    file_mode: int | None = None,
) -> Iterator[None]:
    """컨텍스트 범위 내 모든 원자 쓰기에 타겟 루트 심링크 경계와 최소 권한 파일 모드를 강제한다."""
    root_token = _ACTIVE_WRITE_ROOT.set(target_root) if target_root is not None else None
    mode_token = _ACTIVE_FILE_MODE_MASK.set(file_mode) if file_mode is not None else None
    try:
        yield
    finally:
        if mode_token is not None:
            _ACTIVE_FILE_MODE_MASK.reset(mode_token)
        if root_token is not None:
            _ACTIVE_WRITE_ROOT.reset(root_token)


def _extract_relative_parts_under_root(candidate_path: Path, root_dir: Path) -> tuple[Path, tuple[str, ...]]:
    """candidate_path가 root_dir(또는 resolved root_dir) 하위인지 검증하고 기준 루트와 상대 세그먼트를 반환한다."""
    for base_root in (root_dir, root_dir.resolve()):
        try:
            relative = candidate_path.relative_to(base_root)
            return base_root, relative.parts
        except ValueError:
            continue
    raise PermissionError(f"안전 가드레일: 타겟 경계('{root_dir}') 외부 경로 접근 차단: {candidate_path}")


def has_symlink_under_root(candidate_path: Path, root_dir: Path) -> bool:
    """root_dir 아래의 candidate_path 또는 중간 조상 중 심볼릭 링크가 존재하는지 검사한다."""
    try:
        base_root, rel_parts = _extract_relative_parts_under_root(candidate_path, root_dir)
    except (PermissionError, OSError, RuntimeError):
        return True
    if base_root.is_symlink():
        return True
    current = base_root
    for segment in rel_parts:
        current = current / segment
        if current.is_symlink():
            return True
    return False


def ensure_safe_dir_under_root(directory: Path, root_dir: Path, unlink_symlink: bool = False) -> Path:  # ---- 4
    """root_dir 내부의 중첩 심링크 디렉터리를 차단/해제하고 안전한 실제 디렉터리를 보장한다."""
    base_root, rel_parts = _extract_relative_parts_under_root(directory, root_dir)
    if base_root.is_symlink():
        raise PermissionError(f"안전 가드레일: 타겟 루트가 심볼릭 링크입니다: {base_root}")
    current = base_root
    for segment in rel_parts:
        if not is_safe_single_filename(segment):
            raise PermissionError(f"안전 가드레일: 허용되지 않은 경로 세그먼트입니다: {segment!r}")
        current = current / segment
        if current.is_symlink() or (current.exists() and not current.is_dir()):
            if unlink_symlink:
                current.unlink()
            else:
                raise PermissionError(f"안전 가드레일: 타겟 내부 심링크/비디렉터리 쓰기 차단: {current}")
    directory.mkdir(parents=True, exist_ok=True)
    resolved_dir = directory.resolve()
    resolved_root = root_dir.resolve()
    if directory.is_symlink() or not resolved_dir.is_relative_to(resolved_root):
        raise PermissionError(f"안전 가드레일: 디렉터리가 타겟 루트를 벗어났습니다: {directory}")
    return directory


def validate_write_destination(path: Path, unlink_symlink_dirs: bool = False) -> None:
    """활성 쓰기 루트가 설정되어 있으면 대상 경로의 모든 상위 디렉터리가 심링크 없이 루트 내부인지 보장한다."""
    active_root = _ACTIVE_WRITE_ROOT.get()
    if active_root is None:
        path.parent.mkdir(parents=True, exist_ok=True)
        return
    if not is_safe_single_filename(path.name):
        raise PermissionError(f"안전 가드레일: 안전하지 않은 대상 파일명입니다: {path.name!r}")
    ensure_safe_dir_under_root(path.parent, active_root, unlink_symlink=unlink_symlink_dirs)


def read_text_nofollow(
    path: Path,
    encoding: str = "utf-8",
    errors: str = "strict",
    max_bytes: int | None = None,
) -> str:
    """O_NOFOLLOW로 일반 파일만 열어 텍스트를 읽는다(심링크·특수파일 차단)."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    file_descriptor = os.open(str(path), open_flags)
    try:
        file_stat = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise PermissionError(f"일반 파일이 아닙니다: {path}")
        with os.fdopen(file_descriptor, "rb") as file_handle:
            file_descriptor = -1
            raw_bytes = file_handle.read() if max_bytes is None else file_handle.read(max_bytes)
    finally:
        if file_descriptor >= 0:
            os.close(file_descriptor)
    return raw_bytes.decode(encoding, errors=errors)


def tighten_file_mode_if_wider(path: Path, target_mode: int) -> None:
    """기존 일반 파일이 허용 모드(target_mode)보다 넓은 권한 비트를 가지면 안전하게 축소한다."""
    with contextlib.suppress(OSError):
        current_mode = stat.S_IMODE(path.stat().st_mode)
        if current_mode & ~target_mode:
            os.chmod(path, current_mode & target_mode)


def _prune_stale_entries_in_dir(
    root_dir: Path, current_dir: Path, filenames: list[str], dirnames: list[str], keep_rel_nfc: set[str],
) -> None:
    """단일 디렉터리 내 비활성 파일·심볼릭 링크·빈 하위 폴더를 정리한다."""
    for filename in filenames:
        file_path = current_dir / filename
        with contextlib.suppress(ValueError, OSError):
            rel_key = normalize_unicode_nfc(file_path.relative_to(root_dir).as_posix())
            if rel_key not in keep_rel_nfc:
                file_path.unlink()
    for dirname in dirnames:
        child_dir = current_dir / dirname
        with contextlib.suppress(OSError):
            if child_dir.is_symlink():
                child_dir.unlink()
            else:
                child_dir.rmdir()


def prune_stale_tree(root_dir: Path, keep_files: set[Path]) -> None:
    """관리 디렉터리에서 활성 산출물(keep_files) 외 잔여 파일·심볼릭 링크·빈 디렉터리를 정리한다."""
    if not root_dir.is_dir() or root_dir.is_symlink():
        return
    keep_rel_nfc: set[str] = set()
    for keep_path in keep_files:
        with contextlib.suppress(ValueError):
            keep_rel_nfc.add(normalize_unicode_nfc(keep_path.relative_to(root_dir).as_posix()))

    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=False):
        _prune_stale_entries_in_dir(root_dir, Path(dirpath), filenames, dirnames, keep_rel_nfc)


def is_safe_non_symlink_scoped_file(
    candidate_path: Path,
    allowed_root: Path,
    require_non_empty: bool = False,
) -> bool:
    """심링크(조상 포함)·탈출·시크릿·*.bak이 아닌 허용 루트 내부의 안전한 일반 파일인지 검증한다."""
    if has_symlink_under_root(candidate_path, allowed_root):
        return False
    return is_safe_scoped_file(candidate_path, allowed_root, require_non_empty=require_non_empty)


# ======== 노트 ========
# 1 REPO_ROOT 정체성 기반 자기 스크립트 판별 (CWE-200 차단)
#   설명: 파일명(basename)만으로 test_advanced_quality.py를 매칭하면 타 저장소 파일이 정화 우회되는 치명 결함이 생긴다.
#     반드시 resolve()된 경로가 REPO_ROOT/COLLECTOR_PACKAGE_DIR 내부에 속할 때만 True를 반환한다.
#   관련: 소프트웨어 아키텍처 The Hard Parts (Connascence of Name vs Identity), NIST SP 800-218 SSDF PW.4
#   개념: 경로 정체성 검증, CWE-200 차단
# 2 심볼릭 링크 타겟 보안 검사
#   설명: 링크 이름(note.md)이 아니라 resolve() 최종 대상(~/.ssh/id_rsa 등)까지 검사해 탈출을 봉쇄한다(EC-02).
#   관련: MITRE CWE-59/CWE-61, Efficient Linux at the Command Line Ch.2
#   개념: 심볼릭 링크 탈출 방어, CWE-59/CWE-61
# 3 umask·원본 상한·비정화 0600 권한 모드 계산
#   설명: 하드코딩 0644는 umask 0077과 0600 원본 권한을 무력화해 시크릿을 world-readable로 노출한다(CWE-732).
#     프로세스 umask, --no-sanitize 0600 마스크, 원본 모드 상한 교집합으로 최소 권한을 강제한다.
#   관련: MITRE CWE-732, OWASP ASVS v5.0 V14, NIST SP 800-218 SSDF, 굳코드 배드코드 Ch.4
#   개념: 최소 권한 원칙(Least Privilege), umask 준수
# 4 중첩 심링크 디렉터리 타겟 탈출 차단
#   설명: 최상위 디렉터리만 검사하면 target/by-repo/repo -> outside 같은 중첩 심링크로 외부 덮어쓰기가 가능하다.
#     root_dir에서 목적지까지 모든 세그먼트를 검증해 타겟 외부 쓰기를 원천 봉쇄한다.
#   관련: MITRE CWE-59/CWE-22/CWE-367, OWASP ASVS v5.0 V5.3.2 & V15.4.2
#   개념: 조상 심링크 차단, 쓰기 경계 격리
