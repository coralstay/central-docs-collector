# ---
# title: collector/redaction.py
# description: 시크릿·저작권 파일 차단 필터와 다계층 공개 정화 엔진(RFC 1918 IPv4·단일패스 커스텀 규칙·JSON 키 충돌 방지) (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 정화 로직의 사설 IP 문장 마침표 유출(EC-09), 짧은 호스트 계정명 오탐 치환(EC-21),
#   접두사 일치 경로 훼손(/Users/developer -> ~eloper) 및 NFD 계정명 누락, SSH 키/자격증명 폴더 미차단,
#   커스텀 규칙 O(2R*N) 다중 순회(EC-24), JSON 정화 후 키 충돌 데이터 유실(EC-28),
#   L1 순수 계층에서의 암묵적 Path.home() 호출 및 CC=23 복잡도를 해결하고 순수 도메인 불변식을 보장한다.
#   참고 도서: Code Complete 2 Ch.8·19·25 (방어적 프로그래밍·복잡도·성능 전략), 굳코드 배드코드 Ch.4 (Fail-Safe),
#   실용주의 프로그래머 (단일 정화 경계), 읽기 쉬운 코드 Ch.2-3·13, 유닛 테스팅 단위 테스트 Ch.7,
#   만들면서 배우는 클린아키텍처 Ch.2-4, 리팩터링 2판 (Decompose Conditional).
#   참고 표준: RFC 1918 (Private IPv4), RFC 3986 §2·§3.2.1 (Percent-Encoding·URI Userinfo), RFC 3629 (UTF-8),
#   MITRE CWE-200/CWE-538/CWE-674/CWE-798/CWE-1333, OWASP ASVS v5.0 V8/V13/V14, NIST SP 800-218 (SSDF PW.4).
# [동작] 파일명·경로 차단 판별, 대소문자·퍼센트 인코딩·Cursor 슬러그 대응 계정명 마스킹,
#   선형 O(N) 개인키(PGP·절단 PEM 포함) 스캐너, NFC 정규화 1-pass 커스텀 규칙, 반복 스택 JSON 정화를 수행한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_mutation_quality.py (보안 변이 테스트 >=85%), test_advanced_quality.py, test_security_round5.py로 검증한다.
# [한계] 실행 호스트 홈 디렉터리 해석과 심볼릭 링크 타겟 검사는 L2 env_paths.py·path_security.py가 담당한다.
from __future__ import annotations

import ipaddress
import re
import unicodedata
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from collector.config import (
    EMAIL_RE,
    PUBLIC_BLOCKED_FILENAMES,
    PUBLIC_BLOCKED_PATH_TOKENS,
    PUBLIC_BLOCKED_UUID_PREFIXES,
    REDACTION_PATTERNS,
    SAFE_EMAIL_DOMAINS,
    SECRET_DIR_NAMES,
    SECRET_FILE_NAMES,
    SECRET_JSON_KEY_RE,
    SECRET_SUFFIXES,
    SHORT_COMMON_USERNAMES,
)
from collector.models import RedactionRule
from collector.text_utils import normalize_unicode_nfc

_SCRATCH_BLOCKED_PREFIXES: tuple[str, ...] = ("audit_", "check_", "test_biblio", "test_aladin", "inspect_")
_BLOCKED_EXACT_NAMES: frozenset[str] = frozenset(SECRET_FILE_NAMES | PUBLIC_BLOCKED_FILENAMES)
_PRIVATE_KEY_BEGIN_RE: re.Pattern[str] = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PRIVATE_KEY_END_RE: re.Pattern[str] = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_ARMOR_LINE_RE: re.Pattern[str] = re.compile(
    r"^(?:[A-Za-z0-9+/=_-]{1,}|=[A-Za-z0-9+/=]{4}|[A-Za-z][A-Za-z0-9-]*:\s.*|\.\.\.\s*\[중략.*)$"
)
if TYPE_CHECKING:
    CustomRuleInput = Sequence[RedactionRule | tuple[str, str, str]]


def _is_blocked_filename(filename: str, lower_name: str) -> bool:
    """파일명 자체의 시크릿·저작권·백업·인증서·메타 파일 차단 여부를 판별한다."""
    if filename in _BLOCKED_EXACT_NAMES or lower_name in _BLOCKED_EXACT_NAMES:
        return True
    if lower_name.endswith(SECRET_SUFFIXES):
        return True
    if ".bak." in lower_name or "oauth-token" in lower_name:
        return True
    if lower_name.startswith(".env.") and lower_name != ".env.example":
        return True
    return filename.startswith((".DS_Store", "._"))


def _has_blocked_path_segment(normalized_parts: set[str], lower_name: str) -> bool:
    """경로 세그먼트의 자격증명 폴더·백업 폴더·차단 UUID·스크래치 접두사 여부를 판별한다."""
    if "scratch" in normalized_parts and lower_name.startswith(_SCRATCH_BLOCKED_PREFIXES):
        return True
    for segment in normalized_parts:
        lower_segment = segment.lower()
        if lower_segment in SECRET_DIR_NAMES or lower_segment.endswith(".bak") or ".bak." in lower_segment:
            return True
        if segment in PUBLIC_BLOCKED_PATH_TOKENS or segment.startswith(PUBLIC_BLOCKED_UUID_PREFIXES):
            return True
    return False


def is_secret_or_blocked_path(path: Path) -> bool:
    """순수 경로 문자열/세그먼트만 검사해 시크릿·저작권·백업·캐시 차단 대상인지 판별한다."""
    filename = normalize_unicode_nfc(path.name)
    lower_name = filename.lower()
    if _is_blocked_filename(filename, lower_name):
        return True
    normalized_path_parts = {normalize_unicode_nfc(part) for part in path.parts}
    return _has_blocked_path_segment(normalized_path_parts, lower_name)


def _build_percent_encoded_user_pattern(token: str) -> str:
    """RFC 3986 퍼센트 인코딩(%5F·대소문자 ASCII hex 포함)과 원문 문자를 동시에 매칭하는 정규식 조각을 생성한다."""
    parts: list[str] = []
    for char in token:
        if char.isascii() and char.isalpha():
            lower_hex, upper_hex = f"%{ord(char.lower()):02x}", f"%{ord(char.upper()):02x}"
            parts.append(f"(?:{re.escape(char)}|{lower_hex}|{upper_hex})")
        else:
            encoded = "".join(f"%{byte:02x}" for byte in char.encode("utf-8"))
            parts.append(f"(?:{re.escape(char)}|{encoded})")
    return "".join(parts)


def _build_home_parent_pattern(home_parent_str: str) -> str:
    """macOS /var<->/private/var, /tmp<->/private/tmp 별칭을 순수 문자열로 매칭하는 부모 경로 패턴을 만든다."""
    if home_parent_str.startswith(("/private/var/", "/private/tmp/")) or home_parent_str in {"/private/var", "/private/tmp"}:
        return f"(?:/private)?{re.escape(home_parent_str[len('/private'):])}"
    if home_parent_str.startswith(("/var/", "/tmp/")) or home_parent_str in {"/var", "/tmp"}:
        return f"(?:/private)?{re.escape(home_parent_str)}"
    return re.escape(home_parent_str)


def _mask_standalone_username(text: str, token: str) -> str:
    """단어 경계 외부 일반 영단어와 타 사용자 홈 경로(/Users/alice_admin)를 보존하며 독립 계정명만 치환한다."""
    boundary_pattern = re.compile(
        rf"/(?:Users|home)/[\w.-]+|(?<![A-Za-z0-9]){re.escape(token)}(?![A-Za-z0-9])",
        re.IGNORECASE,
    )
    return boundary_pattern.sub(
        lambda match: match.group(0) if match.group(0).lower().startswith(("/users/", "/home/")) else "coralstay",
        text,
    )


def _contains_user_candidate(normalized_text: str, home_user: str, home_slug: str) -> bool:
    """대소문자·RFC 3986 퍼센트 인코딩을 고려해 텍스트에 계정명 후보가 포함되었는지 빠르게 검사한다."""
    folded_text = normalized_text.casefold()
    folded_user = home_user.casefold()
    folded_slug = home_slug.casefold()
    if folded_user in folded_text or folded_slug in folded_text:
        return True
    if "%" in folded_text:
        unquoted_folded = urllib.parse.unquote(folded_text).casefold()
        return folded_user in unquoted_folded or folded_slug in unquoted_folded
    return False


def mask_home_username(text: str, for_uri: bool = False, home_dir: Path | None = None) -> str:  # ---- 1
    """명시 주입된 로컬 OS 계정명과 홈 절대경로(대소문자·퍼센트 인코딩·Cursor 슬러그 포함)를 치환한다."""
    if not text or home_dir is None:
        return text
    home_dir_str = normalize_unicode_nfc(str(home_dir))
    home_user = normalize_unicode_nfc(home_dir.name)
    if not home_user or home_user.lower() in {"root", "user", "test", "coralstay"}:
        return text
    normalized_text = text if text.isascii() else unicodedata.normalize("NFC", text)
    home_slug = home_user.replace("_", "-")
    if not _contains_user_candidate(normalized_text, home_user, home_slug):
        return text

    user_uri_pattern = _build_percent_encoded_user_pattern(home_user)
    slug_uri_pattern = _build_percent_encoded_user_pattern(home_slug) if home_slug != home_user else user_uri_pattern
    home_parent_str = normalize_unicode_nfc(str(home_dir.parent)).rstrip("/")
    home_dir_pattern = f"{_build_home_parent_pattern(home_parent_str)}/{user_uri_pattern}" if home_parent_str else re.escape(home_dir_str)

    file_uri_pattern = re.compile(rf"file://{home_dir_pattern}(?![\w-])", re.IGNORECASE)
    masked_text = file_uri_pattern.sub("file:///Users/coralstay", normalized_text)
    masked_text = _replace_home_prefix(masked_text, home_dir_pattern, for_uri)
    encoded_user_alt = f"{re.escape(home_slug)}|{re.escape(home_user)}"
    masked_text = re.sub(rf"(?:-Users-|-home-)(?:{encoded_user_alt})-", "", masked_text, flags=re.IGNORECASE)
    masked_text = re.sub(rf"(?:-Users-|-home-)(?:{encoded_user_alt})(?![\w-])", "coralstay", masked_text, flags=re.IGNORECASE)
    masked_text = re.sub(rf"(?<![A-Za-z0-9_-])(?:Users-|home-)(?:{encoded_user_alt})-", "", masked_text, flags=re.IGNORECASE)
    masked_text = re.sub(rf"(?<![A-Za-z0-9_-])(?:Users-|home-)(?:{encoded_user_alt})(?![\w-])", "coralstay", masked_text, flags=re.IGNORECASE)
    path_user_pattern = re.compile(rf"(/(?:Users|home)/)(?:{user_uri_pattern}|{slug_uri_pattern})(?![\w-])", re.IGNORECASE)
    masked_text = path_user_pattern.sub(r"\1coralstay", masked_text)

    if len(home_user) >= 5 and home_user.lower() not in SHORT_COMMON_USERNAMES:
        masked_text = _mask_standalone_username(masked_text, home_user)
        if home_slug != home_user:
            masked_text = _mask_standalone_username(masked_text, home_slug)
    return masked_text


def _replace_home_prefix(text: str, home_dir_pattern: str, for_uri: bool) -> str:
    """홈 디렉터리 절대경로 접두사를 대소문자·퍼센트 인코딩 경계 인식으로 '/Users/coralstay' 또는 '~'로 치환한다."""
    home_pattern = re.compile(rf"{home_dir_pattern}(?![\w-])", re.IGNORECASE)
    return home_pattern.sub("/Users/coralstay" if for_uri else "~", text)


def _apply_custom_rules_single_pass(  # ---- 2
    text: str,
    custom_rules: CustomRuleInput,
    stats: dict[str, int] | None,
) -> str:
    """사용자 정의 정화 사전을 NFC 정규화 후 단일 컴파일 정규식 1-pass로 치환한다 (EC-24 O(N) 최적화)."""
    term_map: dict[str, tuple[str, str]] = {}
    ordered_terms: list[str] = []
    for raw_rule in custom_rules:
        rule = RedactionRule.coerce(raw_rule)
        normalized_term = normalize_unicode_nfc(rule.term)
        if normalized_term and normalized_term not in term_map:
            term_map[normalized_term] = (rule.category, rule.replacement)
            ordered_terms.append(normalized_term)
    if not ordered_terms:
        return text

    ordered_terms.sort(key=len, reverse=True)
    combined_pattern = re.compile("|".join(re.escape(term) for term in ordered_terms))

    def _replace_term(match: re.Match[str]) -> str:
        rule_category, replacement_text = term_map[match.group(0)]
        if stats is not None:
            stats[rule_category] = stats.get(rule_category, 0) + 1
        return replacement_text

    return combined_pattern.sub(_replace_term, text)


def _consume_truncated_private_key_body(text: str, start_offset: int, limit_offset: int) -> int:
    """END 헤더가 절단된 PEM/PGP 개인키 본문(Base64·아머 헤더·중략 표식) 끝 오프셋을 계산한다."""
    cursor = start_offset
    while cursor < limit_offset:
        newline_index = text.find("\n", cursor, limit_offset)
        line_end = limit_offset if newline_index == -1 else newline_index + 1
        stripped = text[cursor:line_end].strip()
        if not stripped or _PEM_ARMOR_LINE_RE.match(stripped):
            cursor = line_end
            continue
        break
    return cursor


def _replace_private_key_blocks(text: str, stats: dict[str, int] | None) -> str:  # ---- 3
    """완전한 PEM/PGP 개인키 및 절단·미닫힘 개인키 블록을 선형 O(N) 스캔으로 정화한다 (CWE-1333·CWE-200)."""
    if "PRIVATE KEY" not in text:
        return text
    chunks: list[str] = []
    cursor = 0
    replaced_count = 0
    while cursor < len(text):
        begin_match = _PRIVATE_KEY_BEGIN_RE.search(text, cursor)
        if begin_match is None:
            chunks.append(text[cursor:])
            break
        chunks.append(text[cursor : begin_match.start()])
        next_begin = _PRIVATE_KEY_BEGIN_RE.search(text, begin_match.end())
        limit_offset = next_begin.start() if next_begin is not None else len(text)
        end_match = _PRIVATE_KEY_END_RE.search(text, begin_match.end(), limit_offset)
        if end_match is not None:
            cursor = end_match.end()
        else:
            cursor = _consume_truncated_private_key_body(text, begin_match.end(), limit_offset)
        chunks.append("[REDACTED_PRIVATE_KEY]")
        replaced_count += 1
    if replaced_count > 0 and stats is not None:
        stats["PRIVATE_KEY"] = stats.get("PRIVATE_KEY", 0) + replaced_count
    return "".join(chunks)


def _replace_valid_private_ipv4(
    text: str,
    pattern: re.Pattern[str],
    replacement_text: str,
    stats: dict[str, int] | None,
) -> str:
    """ipaddress.IPv4Address로 실제 유효 사설 IPv4(RFC 1918)만 검증·치환한다 (EC-09)."""

    def _validate_match(match: re.Match[str]) -> str:
        candidate_ip = match.group(0)
        try:
            parsed_ip = ipaddress.IPv4Address(candidate_ip)
        except ipaddress.AddressValueError:
            return candidate_ip
        if not parsed_ip.is_private:
            return candidate_ip
        if stats is not None:
            stats["PRIVATE_IPV4"] = stats.get("PRIVATE_IPV4", 0) + 1
        return replacement_text

    return pattern.sub(_validate_match, text)


def _replace_personal_emails(text: str, stats: dict[str, int] | None) -> str:
    """안전한 공개/로컬 도메인을 제외한 개인 이메일 주소를 비식별화한다."""

    def _replace_email(match: re.Match[str]) -> str:
        domain = match.group(2).lower()
        if domain in SAFE_EMAIL_DOMAINS or domain.endswith((".example.com", ".noreply.github.com", ".local")):
            return match.group(0)
        if stats is not None:
            stats["PII_EMAIL"] = stats.get("PII_EMAIL", 0) + 1
        return "[REDACTED_EMAIL]"

    return EMAIL_RE.sub(_replace_email, text)


def sanitize_public_text(
    text: str,
    custom_rules: CustomRuleInput | None = None,
    stats: dict[str, int] | None = None,
    preserve_surrogates: bool = False,
    home_dir: Path | None = None,
) -> str:
    """다계층 법적위험·개인정보·시크릿·비속어·호스트 계정명 텍스트 정화 필터 (멱등성 보장)."""
    if not text:
        return text
    sanitized_text = unicodedata.normalize("NFC", text) if preserve_surrogates else normalize_unicode_nfc(text)

    masked_home = mask_home_username(sanitized_text, for_uri=False, home_dir=home_dir)
    if masked_home != sanitized_text and stats is not None:
        stats["LOCAL_HOST_USER"] = stats.get("LOCAL_HOST_USER", 0) + 1
    sanitized_text = masked_home

    if custom_rules:
        sanitized_text = _apply_custom_rules_single_pass(sanitized_text, custom_rules, stats)

    for rule_category, pattern, replacement_text in REDACTION_PATTERNS:
        if rule_category == "PRIVATE_KEY":
            sanitized_text = _replace_private_key_blocks(sanitized_text, stats)
            continue
        if rule_category == "PRIVATE_IPV4":
            sanitized_text = _replace_valid_private_ipv4(sanitized_text, pattern, replacement_text, stats)
            continue
        sanitized_text, substitution_count = pattern.subn(replacement_text, sanitized_text)
        if substitution_count > 0 and stats is not None:
            stats[rule_category] = stats.get(rule_category, 0) + substitution_count

    return _replace_personal_emails(sanitized_text, stats)


def _insert_collision_safe_key(target_dict: dict[object, object], key: object, value: object) -> None:
    """정화 후 두 키가 동일 문자열로 수렴할 때 접미사(_1, _2)로 값 유실을 방지한다 (EC-28)."""
    if key not in target_dict or not isinstance(key, str):
        target_dict[key] = value
        return
    suffix_index = 1
    disambiguated_key = f"{key}_{suffix_index}"
    while disambiguated_key in target_dict:
        suffix_index += 1
        disambiguated_key = f"{key}_{suffix_index}"
    target_dict[disambiguated_key] = value


def _sanitize_json_scalar(
    raw_value: object,
    secret_key: bool,
    custom_rules: CustomRuleInput,
    stats: dict[str, int],
    home_dir: Path | None,
) -> object:
    """JSON 스칼라 값을 정화하며 시크릿 키 하위의 비공백 문자열은 즉시 마스킹한다."""
    if not isinstance(raw_value, str):
        return raw_value
    stripped = raw_value.strip()
    if secret_key and stripped and not stripped.startswith("[REDACTED"):
        stats["GENERIC_KEY_ASSIGN"] = stats.get("GENERIC_KEY_ASSIGN", 0) + 1
        return "[REDACTED_KEY]"
    return sanitize_public_text(raw_value, custom_rules=custom_rules, stats=stats, home_dir=home_dir)


def _step_json_container(
    frame: list[object],
    work_stack: list[list[object]],
    custom_rules: CustomRuleInput,
    stats: dict[str, int],
    home_dir: Path | None,
) -> None:
    """반복 스택의 단일 리스트/딕셔너리 프레임에서 다음 원소 1건을 처리한다."""
    kind = frame[0]
    source_items: list[object] = frame[1]  # type: ignore[assignment]
    cursor: int = frame[3]  # type: ignore[assignment]
    if cursor >= len(source_items):
        work_stack.pop()
        return
    frame[3] = cursor + 1
    if kind == "list":
        target_list: list[object] = frame[2]  # type: ignore[assignment]
        raw_element = source_items[cursor]
        clean_element = _allocate_or_sanitize_child(raw_element, False, work_stack, custom_rules, stats, home_dir)
        target_list.append(clean_element)
        return
    target_dict: dict[object, object] = frame[2]  # type: ignore[assignment]
    raw_key, raw_value = source_items[cursor]  # type: ignore[misc]
    clean_key: object = (
        sanitize_public_text(raw_key, custom_rules=custom_rules, stats=stats, home_dir=home_dir)
        if isinstance(raw_key, str) else raw_key
    )
    is_secret = isinstance(raw_key, str) and bool(SECRET_JSON_KEY_RE.match(raw_key.strip()))
    clean_value = _allocate_or_sanitize_child(raw_value, is_secret, work_stack, custom_rules, stats, home_dir)
    _insert_collision_safe_key(target_dict, clean_key, clean_value)


def _allocate_or_sanitize_child(
    raw_child: object,
    is_secret: bool,
    work_stack: list[list[object]],
    custom_rules: CustomRuleInput,
    stats: dict[str, int],
    home_dir: Path | None,
) -> object:
    """자식이 컨테이너이면 새 컨테이너를 할당해 스택에 푸시하고, 스칼라면 즉시 정화한다."""
    if isinstance(raw_child, list):
        child_list: list[object] = []
        work_stack.append(["list", raw_child, child_list, 0])
        return child_list
    if isinstance(raw_child, dict):
        child_dict: dict[object, object] = {}
        work_stack.append(["dict", list(raw_child.items()), child_dict, 0])
        return child_dict
    return _sanitize_json_scalar(raw_child, is_secret, custom_rules, stats, home_dir)


def sanitize_json_value(  # ---- 4
    json_value: object,
    custom_rules: CustomRuleInput,
    stats: dict[str, int],
    home_dir: Path | None = None,
) -> object:
    """JSON/JSONL 구조를 유지하며 반복 스택(무재귀)으로 문자열·시크릿 키-값·충돌 키를 정화한다."""
    if isinstance(json_value, list):
        root_result: object = []
        work_stack: list[list[object]] = [["list", json_value, root_result, 0]]
    elif isinstance(json_value, dict):
        root_result = {}
        work_stack = [["dict", list(json_value.items()), root_result, 0]]
    else:
        return _sanitize_json_scalar(json_value, False, custom_rules, stats, home_dir)
    while work_stack:
        _step_json_container(work_stack[-1], work_stack, custom_rules, stats, home_dir)
    return root_result


# ======== 노트 ========
# 1 호스트 계정명 경계·대소문자·RFC 3986 퍼센트 인코딩·Cursor 슬러그 마스킹
#   설명: 단순 문자열 치환은 짧은 단어('dev')를 훼손하고(EC-21), 대소문자 구분·%5F 인코딩·비접두 Users-<user>- 슬러그를
#     놓치면 macOS APFS/URI/Cursor 경로에서 계정명이 유출된다. 경계 인식 대소문자·퍼센트 인코딩 정규식으로 차단한다.
#   관련: 읽기 쉬운 코드 Ch.13, Code Complete 2 Ch.8, RFC 3986 §2
#   개념: 경계 인식 치환, 퍼센트 인코딩 마스킹
# 2 단일 패스 커스텀 정화 정규식 (NFC 정규화)
#   설명: 규칙 R개마다 count()+replace()를 반복하던 O(2R*N) 루프를 NFC 정규화 1-pass 통합 정규식으로 교체했다(EC-24).
#   관련: Code Complete 2 Ch.25 (성능 전략), 데이터 중심 어플리케이션 설계 Ch.1, RFC 3629
#   개념: 단일 패스 정규식, 시간복잡도 최적화, NFC 통일
# 3 선형 O(N) 개인키(PGP·절단 PEM 포함) 스캐너
#   설명: .*? 정규식은 다수 미닫힘 BEGIN 헤더에서 O(N^2) ReDoS를 유발하고 절단된 PEM은 정화를 우회한다.
#     선형 스캔으로 완전·PGP·절단 개인키를 모두 O(N) 시간에 정화한다.
#   관련: MITRE CWE-1333, MITRE CWE-200, OWASP ASVS v5.0 V14
#   개념: 선형 스캐너, ReDoS 방어, 절단 키 정화
# 4 반복 스택 기반 무재귀 JSON 정화 및 시크릿 키-값 마스킹
#   설명: 재귀 호출은 1,200단계 중첩 JSON에서 RecursionError DoS(CWE-674)를 유발하며,
#     JSON 객체의 api_key/client_secret/password 키-값은 문자열 매칭만으로 누락될 수 있다.
#   관련: MITRE CWE-674, MITRE CWE-200, 굳코드 배드코드 Ch.4 (Fail-Safe)
#   개념: 명시적 스택 반복 순회, JSON KV 시크릿 정화
