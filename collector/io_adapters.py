# ---
# title: collector/io_adapters.py
# description: 사용자 정화 규칙 로더(리스트 타입 가드), 안전 JSONL 스트리머, SQLite WAL 읽기, Antigravity 히스토리 인덱스 로더 (L2 Infra)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ports.py의 _parse_redaction_rule_group()에 isinstance(raw_terms, list) 가드가 없어
#   문자열 "terms": "abc"를 문자 단위로 순회해 수집 문서 전체를 훼손하는 결함이 있었다.
#   또한 Antigravity history.jsonl 워크스페이스 맵 로딩이 prompt_extractors.py와 trajectory_antigravity.py에
#   미묘한 차이와 함께 중복되어 있었다. 외부 JSON/JSONL/SQLite 읽기 어댑터를 단일 L2 모듈로 응집한다.
#   참고 도서: Code Complete 2 Ch.8 (외부 경계 방어적 프로그래밍), 굳코드 배드코드 Ch.4 (Fail-Safe 입력 검증),
#   실용주의 프로그래머 ("죽은 프로그램은 거짓말을 하지 않는다" · DRY/SSOT),
#   데이터 중심 어플리케이션 설계 Ch.3 (SQLite WAL), 클린 소프트웨어 Ch.8 (SRP).
#   참고 표준: SQLite URI Docs (https://www.sqlite.org/uri.html#uriimmutable),
#   MITRE CWE-59/CWE-367/CWE-636, OWASP ASVS v5.0 V14/V16, NIST SP 800-218 SSDF PW.4, ISO/IEC 25010:2023.
# [동작] 엄격 Fail-Closed 모드(strict=True)를 지원하는 정화 규칙 로더, O_NOFOLLOW·RecursionError 안전 JSONL 스트리머,
#   심링크/*.bak 차단·WAL 안전 SQLite 조회, Antigravity history.jsonl 통합 인덱스 로드를 수행한다.
# [확인] test_central_docs_collector.py, test_differential_quality.py (DF-4 WAL),
#   test_resilience_quality.py (CC-3 WAL 동시성), test_advanced_quality.py, test_security_round5.py로 검증한다.
# [한계] 읽기 전용 I/O 어댑터이며 디스크 쓰기나 파일 락은 filesystem.py·locking.py가 담당한다.
from __future__ import annotations

import contextlib
import errno
import json
import os
import sqlite3
import stat
import urllib.parse
from collections.abc import Iterator, Mapping
from pathlib import Path

from collector.config import SECRET_DIR_NAMES
from collector.env_paths import resolve_redaction_config_path
from collector.models import AntigravityHistoryIndex, RedactionRule
from collector.path_security import (
    has_symlink_under_root,
    is_safe_scoped_file,
)
from collector.text_utils import normalize_unicode_nfc


def _parse_redaction_rule_group(group: object, strict: bool = False) -> list[RedactionRule]:  # ---- 1
    """단일 정화 규칙 JSON 그룹에서 타입 검증을 거쳐 RedactionRule 목록을 추출한다."""
    if not isinstance(group, dict):
        if strict:
            raise ValueError("정화 규칙 그룹은 JSON 객체(dict)여야 합니다.")
        return []
    raw_terms = group.get("terms")
    if not isinstance(raw_terms, list):
        if strict:
            raise ValueError("정화 규칙 그룹의 'terms' 필드는 문자열 배열(list)이어야 합니다.")
        return []
    rule_category = normalize_unicode_nfc(str(group.get("category") or "CUSTOM_TERM"))
    replacement_text = normalize_unicode_nfc(str(group.get("replacement") or "[REDACTED]"))
    parsed_rules: list[RedactionRule] = []
    for raw_term in raw_terms:
        if not isinstance(raw_term, str):
            if strict:
                raise ValueError(f"정화 규칙 'terms' 원소는 문자열이어야 합니다: {type(raw_term).__name__}")
            continue
        normalized_term = normalize_unicode_nfc(raw_term.strip())
        if normalized_term:
            parsed_rules.append(
                RedactionRule(category=rule_category, term=normalized_term, replacement=replacement_text)
            )
    return parsed_rules


def _stat_redaction_config_strict(redaction_config_path: Path, require_exists: bool) -> os.stat_result | None:
    """정화 설정 경로를 lstat/stat으로 검증한다(미존재·sandbox EPERM 처리, 깨진 심링크·비일반 파일 거부)."""
    try:
        link_stat = os.lstat(redaction_config_path)
    except (FileNotFoundError, NotADirectoryError) as missing_error:
        if require_exists:
            raise FileNotFoundError(f"명시된 정화 설정 파일이 존재하지 않습니다: {redaction_config_path}") from missing_error
        return None
    except PermissionError as perm_error:
        if not require_exists and perm_error.errno == errno.EPERM:
            return None
        raise
    if stat.S_ISLNK(link_stat.st_mode):
        try:
            target_stat = os.stat(redaction_config_path)
        except OSError as broken_error:
            raise ValueError(f"정화 설정 경로가 깨진 심볼릭 링크입니다: {redaction_config_path}") from broken_error
        if not stat.S_ISREG(target_stat.st_mode):
            raise ValueError(f"정화 설정 경로가 일반 파일이 아닙니다: {redaction_config_path}")
        return target_stat
    if not stat.S_ISREG(link_stat.st_mode):
        raise ValueError(f"정화 설정 경로가 일반 파일이 아닙니다: {redaction_config_path}")
    return link_stat


def _load_redaction_rules_strict(redaction_config_path: Path, require_exists: bool) -> list[RedactionRule]:  # ---- 2
    """strict=True(Fail-Closed): 존재하는 정화 설정 파일의 읽기·JSON·스키마 오류를 예외로 즉시 중단한다."""
    if _stat_redaction_config_strict(redaction_config_path, require_exists=require_exists) is None:
        return []
    raw_text = redaction_config_path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError) as parse_error:
        raise ValueError(f"정화 설정 JSON 파싱 실패({redaction_config_path}): {parse_error}") from parse_error
    schema_valid = isinstance(data, dict) and isinstance(data.get("rules"), list)
    if not schema_valid:
        raise ValueError(f"정화 설정 스키마 오류({redaction_config_path}): 최상위 객체에 'rules' 배열이 필요합니다.")
    rules: list[RedactionRule] = []
    for group in data["rules"]:  # type: ignore[index]
        rules.extend(_parse_redaction_rule_group(group, strict=True))
    rules.sort(key=lambda rule: len(rule.term), reverse=True)
    return rules


def load_custom_redaction_rules(
    config_path: Path | None = None,
    default_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    strict: bool = False,
    require_exists: bool = False,
) -> list[RedactionRule]:
    """로컬 비공개 설정 파일(명시 인자 > 환경변수 > XDG_CONFIG_HOME > 기본값)에서 정화 규칙을 로드한다."""
    redaction_config_path = resolve_redaction_config_path(config_path, default_path=default_path, env=env)
    if strict:
        return _load_redaction_rules_strict(redaction_config_path, require_exists=require_exists)
    try:
        if not redaction_config_path.is_file():
            return []
    except OSError:
        return []
    rules: list[RedactionRule] = []
    with contextlib.suppress(OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError, RecursionError):
        data = json.loads(redaction_config_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return []
        raw_rules = data.get("rules")
        if not isinstance(raw_rules, list):
            return []
        for group in raw_rules:
            rules.extend(_parse_redaction_rule_group(group))
    rules.sort(key=lambda rule: len(rule.term), reverse=True)
    return rules


def _open_text_nofollow(path: Path, errors: str) -> object | None:
    """O_NOFOLLOW로 일반 파일만 열어 UTF-8 텍스트 핸들을 반환한다(심링크·비일반 파일이면 None)."""
    file_descriptor = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(file_descriptor).st_mode):
            os.close(file_descriptor)
            return None
        return os.fdopen(file_descriptor, "r", encoding="utf-8", errors=errors)
    except BaseException:
        os.close(file_descriptor)
        raise


def iter_nonempty_lines(path: Path, errors: str = "replace", nofollow: bool = False) -> Iterator[str]:
    """파일에서 공백이 아닌 텍스트 행을 안전하게 스트리밍한다 (OSError·O_NOFOLLOW 심링크 시 조용히 종료)."""
    try:
        file_handle = _open_text_nofollow(path, errors) if nofollow else path.open("r", encoding="utf-8", errors=errors)
    except OSError:
        return
    if file_handle is None:
        return
    with file_handle:  # type: ignore[union-attr]
        for raw_line in file_handle:  # type: ignore[attr-defined]
            stripped_line = raw_line.strip()
            if stripped_line:
                yield stripped_line


def iter_jsonl_dicts(path: Path, errors: str = "replace", nofollow: bool = False) -> Iterator[dict[str, object]]:
    """JSONL 파일에서 유효한 JSON 객체 행만 안전하게 스트리밍한다."""
    for stripped_line in iter_nonempty_lines(path, errors=errors, nofollow=nofollow):
        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, RecursionError):
            parsed = json.loads(stripped_line)
            if isinstance(parsed, dict):
                yield parsed


def load_antigravity_history_index(history_file_path: Path, gemini_home: Path) -> AntigravityHistoryIndex:
    """Antigravity history.jsonl에서 대화별 워크스페이스 매핑과 주 세션 ID 집합을 단일 경로로 로드한다 (SSOT)."""
    if not is_safe_scoped_file(history_file_path, gemini_home):
        return AntigravityHistoryIndex(workspace_by_conversation={}, primary_conversations=frozenset())
    workspace_by_conversation: dict[str, str] = {}
    primary_ids: set[str] = set()
    for record_dict in iter_jsonl_dicts(history_file_path, nofollow=not history_file_path.is_symlink()):
        conversation_id = str(record_dict.get("conversationId") or "")
        workspace_path_str = str(record_dict.get("workspace") or "")
        if not conversation_id:
            continue
        primary_ids.add(conversation_id)
        if workspace_path_str:
            workspace_by_conversation[conversation_id] = workspace_path_str
    return AntigravityHistoryIndex(
        workspace_by_conversation=workspace_by_conversation,
        primary_conversations=frozenset(primary_ids),
    )


def _has_quarantined_sqlite_segment(path: Path) -> bool:
    """SQLite 경로에 *.bak 격리 세그먼트 또는 민감 자격증명 디렉터리가 포함되었는지 판별한다."""
    for part in path.parts:
        lower_part = normalize_unicode_nfc(part).lower()
        if lower_part in SECRET_DIR_NAMES or lower_part.endswith(".bak") or ".bak." in lower_part:
            return True
    return False


def _is_sqlite_within_root(db_path: Path, resolved_db: Path, allowed_root: Path) -> bool:
    """SQLite 경로가 조상 심링크 없이 allowed_root 내부에 포함되는지 검증한다."""
    if has_symlink_under_root(db_path, allowed_root):
        return False
    try:
        return resolved_db.is_relative_to(allowed_root.resolve())
    except (OSError, RuntimeError):
        return False


def _is_safe_sqlite_file(db_path: Path, allowed_root: Path | None) -> bool:
    """SQLite 파일(.sqlite/.db) 및 -wal/-shm 사이드카가 심링크·*.bak·루트 이탈이 아닌 일반 파일인지 검증한다."""
    if db_path.is_symlink() or _has_quarantined_sqlite_segment(db_path):
        return False
    try:
        resolved_db = db_path.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    if _has_quarantined_sqlite_segment(resolved_db):
        return False
    if allowed_root is not None and not _is_sqlite_within_root(db_path, resolved_db, allowed_root):
        return False
    if any((db_path.parent / f"{db_path.name}{suffix}").is_symlink() for suffix in ("-wal", "-shm")):
        return False
    try:
        file_descriptor = os.open(str(db_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            return stat.S_ISREG(os.fstat(file_descriptor).st_mode)
        finally:
            os.close(file_descriptor)
    except OSError:
        return False


def read_sqlite_readonly(
    db_path: Path,
    query: str,
    allowed_root: Path | None = None,
) -> list[tuple[object, ...]]:  # ---- 3
    """SQLite DB를 심링크/*.bak 차단 및 mode=ro 우선(WAL 일관성 보장)으로 읽기 전용 조회한다."""
    if not _is_safe_sqlite_file(db_path, allowed_root):
        return []
    try:
        resolved_db_path = db_path.resolve()
    except (OSError, RuntimeError):
        return []

    encoded_path = urllib.parse.quote(str(resolved_db_path), safe="/:")
    for uri_suffix in ("mode=ro", "mode=ro&immutable=1"):
        uri = f"file:{encoded_path}?{uri_suffix}"
        try:
            with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as sqlite_connection:
                sqlite_connection.execute("PRAGMA query_only = ON")
                sqlite_connection.execute("PRAGMA busy_timeout = 5000")
                return sqlite_connection.execute(query).fetchall()
        except (sqlite3.OperationalError, OSError):
            continue
        except sqlite3.Error:
            return []
    return []


# ======== 노트 ========
# 1 정화 규칙 JSON 리스트·문자열 타입 가드
#   설명: Python str은 iterable이므로 malformed JSON("terms": "abc")을 그대로 순회하면 단일 문자 규칙으로
#     수집 본문 전체가 치환 훼손된다. list/str 타입을 엄격 검증해 Fail-Safe하게 처리한다.
#   관련: Code Complete 2 Ch.8, 굳코드 배드코드 Ch.4
#   개념: Fail-Safe, 경계 타입 검증
# 2 Fail-Closed 사용자 정화 설정 로더 (strict=True)
#   설명: 수집 파이프라인(sanitize=True)에서 정화 설정 파일의 JSON 문법/스키마/읽기 오류를 묵살하면
#     비공개 PII가 원문 유출되면서 PASS 리포트가 발행된다(CWE-636). strict=True로 즉시 중단한다.
#   관련: MITRE CWE-636, OWASP ASVS v5.0 V14/V16, 실용주의 프로그래머 ("죽은 프로그램은 거짓말을 하지 않는다")
#   개념: Fail-Closed, 보안 설정 무결성
# 3 SQLite WAL 정합성 우선 읽기 및 심링크/*.bak 차단
#   설명: immutable=1을 먼저 쓰면 활성 -wal 미체크포인트 레코드가 누락될 수 있고(EC-07),
#     심링크 DB를 그대로 열면 *.bak 격리 파일이나 루트 외부 DB가 유출된다(CWE-59).
#   관련: https://www.sqlite.org/uri.html#uriimmutable, MITRE CWE-59, 데이터 중심 어플리케이션 설계 Ch.3
#   개념: SQLite WAL, O_NOFOLLOW 검증, 읽기 일관성
