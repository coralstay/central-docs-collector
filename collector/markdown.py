# ---
# title: collector/markdown.py
# description: CommonMark/GFM 테이블 이스케이프, 동적 백틱 펜스, RFC 8089/3986 file:// URI 인코더, 380KB 청크 분할기 (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 7개 문자만 수동 치환해 %/#/? 경로가 깨지던 file:// URI 인코딩(EC-23),
#   380KB 초과 단일 거대 블록을 분할하지 못하던 청크 분할기(EC-26),
#   두 곳에 복제되어 있던 청크 패킹 루프를 단일 순수 마크다운 유틸리티 모듈로 통합한다.
#   참고 도서: Code Complete 2 Ch.8 (경계값 검사), 리팩터링 2판 Ch.3 (중복 제거),
#   굳코드 배드코드 Ch.3 (예측 가능한 이름: to_masked_file_uri).
#   참고 표준: RFC 8089 (file URI scheme), RFC 3986 §2 (Percent-Encoding), RFC 3987 (IRI).
# [동작] 테이블 셀 이스케이프, 동적 백틱 코드펜스 래핑, 마스킹+퍼센트 인코딩 file:// URI 생성,
#   UTF-8 바이트 상한 준수 단일/멀티파트 마크다운 블록 분할기를 제공한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_differential_quality.py (DF-3 RFC 3986 차분), test_behavioral_quality.py (MR-4·EC-26 380KB 분할),
#   test_advanced_quality.py (L1 경계 피트니스)로 검증한다.
# [한계] 마크다운 문자열 생성과 분할만 담당하며 디스크 쓰기는 L2/L3 라이터가 수행한다.
from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import TypeVar

from collector.config import BACKTICK_RUN_RE
from collector.redaction import mask_home_username
from collector.text_utils import normalize_unicode_nfc

_URI_ASCII_SAFE_CHARS: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/:@!$&*+,="
)

BlockT = TypeVar("BlockT")


def _encode_iri_path(path_text: str) -> str:  # ---- 1
    """ASCII 예약/제어/공백 문자(%, #, ?, ;, 괄호, 공백 등)는 RFC 3986 퍼센트 인코딩하고 비-ASCII 한글 IRI는 보존한다."""
    encoded_chars: list[str] = []
    for char in path_text:
        code_point = ord(char)
        if code_point < 128:
            if char in _URI_ASCII_SAFE_CHARS:
                encoded_chars.append(char)
            else:
                encoded_chars.append(urllib.parse.quote(char, safe=""))
        else:
            encoded_chars.append(char)
    return "".join(encoded_chars)


def to_masked_file_uri(path_or_str: Path | str, home_dir: Path | None = None) -> str:
    """경로의 로컬 계정명을 마스킹하고 RFC 8089/3986 호환 CommonMark 안전 file:// URI를 반환한다."""
    normalized_path = normalize_unicode_nfc(str(path_or_str))
    if normalized_path.startswith("~/"):
        normalized_path = "/Users/coralstay/" + normalized_path[2:]
    elif normalized_path == "~":
        normalized_path = "/Users/coralstay"
    masked_path = mask_home_username(normalized_path, for_uri=True, home_dir=home_dir)
    encoded_path = _encode_iri_path(masked_path)
    return f"file://{encoded_path}"


def escape_md_table(text: str) -> str:
    """마크다운 테이블 셀 내부 파이프(|)와 개행 문자를 안전하게 이스케이프한다."""
    return normalize_unicode_nfc(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def wrap_markdown_code_block(text: str, lang: str = "text") -> list[str]:
    """본문 내 최장 연속 백틱보다 1개 긴 펜스(최소 3개)로 코드블록을 감싼다."""
    normalized_text = normalize_unicode_nfc(text)
    max_ticks = max((len(match.group(0)) for match in BACKTICK_RUN_RE.finditer(normalized_text)), default=0)
    fence = "`" * max(3, max_ticks + 1)
    return [f"{fence}{lang}", normalized_text, fence]


def split_text_by_utf8_bytes(text: str, max_bytes: int) -> list[str]:  # ---- 2
    """단일 초대형 텍스트를 UTF-8 멀티바이트 문자 경계를 깨뜨리지 않고 max_bytes 이하 조각으로 분할한다 (EC-26)."""
    if max_bytes <= 0 or len(text.encode("utf-8")) <= max_bytes:
        return [text]

    segments: list[str] = []
    current_chars: list[str] = []
    current_bytes = 0
    for char in text:
        char_bytes = len(char.encode("utf-8"))
        if current_chars and current_bytes + char_bytes > max_bytes:
            segments.append("".join(current_chars))
            current_chars = [char]
            current_bytes = char_bytes
        else:
            current_chars.append(char)
            current_bytes += char_bytes
    if current_chars:
        segments.append("".join(current_chars))
    return segments


def pack_sized_blocks(
    blocks: list[tuple[BlockT, int]],
    max_body_bytes: int,
) -> list[list[BlockT]]:
    """(블록, UTF-8 바이트 크기) 목록을 max_body_bytes 이하 청크 리스트로 결정적 패킹한다."""
    chunks: list[list[BlockT]] = []
    current_chunk: list[BlockT] = []
    current_bytes = 0
    for block_payload, block_byte_size in blocks:
        if current_chunk and current_bytes + block_byte_size > max_body_bytes:
            chunks.append(current_chunk)
            current_chunk = [block_payload]
            current_bytes = block_byte_size
        else:
            current_chunk.append(block_payload)
            current_bytes += block_byte_size
    if current_chunk:
        chunks.append(current_chunk)
    return chunks


def build_part_navigation_bar(
    index_link: str,
    filenames: list[str],
    part_number: int,
) -> str:
    """멀티파트 마크다운 문서의 상/하단 이전·다음 파트 내비게이션 바를 생성한다."""
    total_parts = len(filenames)
    nav_parts = [index_link]
    if total_parts > 1:
        if part_number > 1:
            nav_parts.append(f"[← 이전 파트](./{filenames[part_number - 2]})")
        nav_parts.append(f"**Part {part_number}/{total_parts}**")
        if part_number < total_parts:
            nav_parts.append(f"[다음 파트 →](./{filenames[part_number]})")
    return " · ".join(nav_parts)


# ======== 노트 ========
# 1 RFC 8089 / RFC 3986 ASCII 퍼센트 인코딩 + RFC 3987 한글 IRI 보존
#   설명: 기존 7개 문자 수동 replace()는 %, #, ?, ; 등을 누락해 마크다운 링크가 절단되었다(EC-23).
#     ASCII 불안전 문자는 모두 urllib.parse.quote로 인코딩하고 한글 IRI는 가독성·기존 테스트 계약을 유지한다.
#   관련: RFC 8089 (https://www.rfc-editor.org/info/rfc8089), RFC 3986 §2
#   개념: URI 퍼센트 인코딩, IRI 보존
# 2 380KB 초과 단일 블록 UTF-8 경계 안전 분할
#   설명: 단일 프롬프트나 도구 출력이 max_body_bytes를 초과하면 UTF-8 문자 단위로 안전 분할해
#     GitHub 마크다운 웹 렌더링 한계를 넘지 않도록 보장한다(EC-26).
#   관련: Code Complete 2 Ch.8 (경계값 검사), RFC 3629
#   개념: UTF-8 경계 분할, 크기 상한 불변식
