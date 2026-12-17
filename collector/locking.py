# ---
# title: collector/locking.py
# description: 동일 target_dir 동시 실행 직렬화를 위한 POSIX fcntl.flock 배타적 파일 락 모듈 (L2 Infra)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ports.py가 fcntl 락을 RuntimeContext·SQLite·정화 로더와 함께 묶어 불필요한 이행적 의존을 유발했다.
#   배타 파일 락을 단일 책임(SRP) 모듈로 분리해 동시성 제어 경계를 격리한다.
#   참고 도서: 데이터 중심 어플리케이션 설계 Ch.7 (격리·갱신 손실 방지), 클린 소프트웨어 Ch.8 (SRP),
#   소프트웨어 아키텍처 The Hard Parts (결합도 통제).
#   참고 표준: POSIX.1-2024 fcntl/flock & open(2) O_NOFOLLOW, MITRE CWE-59/CWE-367/CWE-732, NIST SP 800-218 SSDF.
# [동작] lstat으로 현재 사용자 소유 0700 실제 디렉터리를 검증하고 O_NOFOLLOW + fstat + fchmod(0600)로
#   target_dir의 SHA-256 키 기반 락 파일에 대해 유한 대기 시간 동안 비블로킹 LOCK_EX를 획득·해제한다.
# [확인] test_resilience_quality.py (CC-1 4프로세스 동시 수집), test_unit_security_and_io.py,
#   test_security_round5.py (Round 5 락 심링크·소유권·권한 회귀)로 검증한다.
# [한계] fcntl.flock은 POSIX/macOS 로컬 파일시스템 전용이며 분산 NFS 락은 지원하지 않는다.
from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import stat
import time
from pathlib import Path
from types import TracebackType

from collector.env_paths import resolve_target_lock_path


def _verify_owned_directory(lock_dir: Path, dir_stat: os.stat_result) -> None:
    """락 디렉터리가 심링크가 아닌 현재 사용자 소유 실제 디렉터리인지 검증한다."""
    if not stat.S_ISDIR(dir_stat.st_mode):
        raise PermissionError(f"락 디렉터리가 일반 디렉터리가 아닙니다(심링크/파일 차단): {lock_dir}")
    if dir_stat.st_uid != os.getuid():
        raise PermissionError(f"락 디렉터리 소유자가 현재 사용자와 일치하지 않습니다: {lock_dir}")


def _ensure_secure_lock_directory(lock_dir: Path) -> None:  # ---- 1
    """락 디렉터리를 0700으로 생성·검증하고 심링크·타인 소유·과다 권한 시 Fail-Closed로 차단한다."""
    try:
        dir_stat = os.lstat(lock_dir)
    except FileNotFoundError:
        lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dir_stat = os.lstat(lock_dir)
    _verify_owned_directory(lock_dir, dir_stat)
    if stat.S_IMODE(dir_stat.st_mode) & 0o077 != 0:
        os.chmod(lock_dir, 0o700)
        recheck_stat = os.lstat(lock_dir)
        _verify_owned_directory(lock_dir, recheck_stat)
        if stat.S_IMODE(recheck_stat.st_mode) & 0o077 != 0:
            raise PermissionError(f"락 디렉터리 권한(0700) 강화에 실패했습니다: {lock_dir}")


def _open_secure_lock_file(lock_path: Path) -> int:
    """O_NOFOLLOW로 락 파일을 열고 fstat(일반 파일·소유자 일치)과 fchmod(0600)를 검증한다."""
    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    file_descriptor = os.open(str(lock_path), open_flags, 0o600)
    try:
        file_stat = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_uid != os.getuid():
            raise PermissionError(f"안전하지 않은 락 파일입니다(일반 파일·본인 소유 필수): {lock_path}")
        if stat.S_IMODE(file_stat.st_mode) != 0o600:
            os.fchmod(file_descriptor, 0o600)
    except BaseException:
        os.close(file_descriptor)
        raise
    return file_descriptor


class ExclusiveFileLock:  # ---- 2
    """동일 target_dir에 대한 동시 프로세스 실행을 직렬화하는 fcntl.flock 배타 락 (EC-03)."""

    def __init__(self, target_dir: Path, timeout_seconds: float = 30.0) -> None:
        self._lock_path = resolve_target_lock_path(target_dir)
        self._timeout_seconds = max(0.0, timeout_seconds)
        self._lock_file_descriptor: int | None = None

    def __enter__(self) -> None:
        """대상 타겟 디렉터리의 배타적 파일 락을 유한 대기 시간 내에 안전하게 획득한다."""
        _ensure_secure_lock_directory(self._lock_path.parent)
        file_descriptor = _open_secure_lock_file(self._lock_path)
        deadline = time.monotonic() + self._timeout_seconds
        try:
            self._acquire_with_retry(file_descriptor, deadline)
        except BaseException:
            os.close(file_descriptor)
            raise
        self._lock_file_descriptor = file_descriptor

    def _acquire_with_retry(self, file_descriptor: int, deadline: float) -> None:
        """비블로킹 LOCK_EX를 유한 대기 시간 동안 재시도한다."""
        while True:
            try:
                fcntl.flock(file_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except OSError as os_error:
                if os_error.errno not in {errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK}:
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"다른 central-docs 프로세스가 실행 중이어서 락을 획득하지 못했습니다: {self._lock_path}"
                    ) from os_error
                time.sleep(0.02)

    def __exit__(
        self,
        _exception_type: type[BaseException] | None,
        _exception_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        """보유 중인 배타적 파일 락을 해제하고 파일 디스크립터를 닫는다."""
        if self._lock_file_descriptor is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(self._lock_file_descriptor, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(self._lock_file_descriptor)
            self._lock_file_descriptor = None


# ======== 노트 ========
# 1 락 디렉터리·파일 심링크 추적 차단 및 소유권·권한 검증
#   설명: O_NOFOLLOW 없이 락 파일을 열거나 chmod 오류를 무시하면 사전 배치된 심링크를 따라 외부 파일을
#     생성·권한변경할 수 있다(CWE-59/CWE-732). lstat·fstat·fchmod·O_NOFOLLOW로 Fail-Closed 검증한다.
#   관련: POSIX.1-2024 open(2) O_NOFOLLOW, MITRE CWE-59/CWE-367/CWE-732, OWASP ASVS v5.0 V15.4.2
#   개념: O_NOFOLLOW, lstat/fstat 소유권 검증, Fail-Closed
# 2 fcntl.flock 배타 락
#   설명: 동시 실행 시 .cdc_tmp_* 상호 삭제, MANIFEST/JSONL Lost Update, .git/index.lock 충돌을 막는다(EC-03).
#   관련: 데이터 중심 어플리케이션 설계 Ch.7, MITRE CWE-367
#   개념: 배타 락, 직렬화, TOCTOU 방어
