# ---
# title: collector/filesystem.py
# description: POSIX 원자적 파일 쓰기·스트리밍 복사·원자적 하드링크 교체·트리 정리·비UTF-8 안전 정화 복사 (L2 Infra)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 비UTF-8 텍스트 파일(UTF-32/UTF-16 BOM 및 무-BOM UTF-16/CP949)의 시크릿 정화 우회(EC-01),
#   _link_or_copy의 비원자 창 및 SIGTERM/BaseException 임시 하드링크 누수(EC-17·CC-4),
#   대용량 파일 2배 RAM 상주 복사·JSONL 메모리 폭발(EC-24), O_NOFOLLOW 없는 TOCTOU 심링크 스왑(CC-2),
#   서로게이트 UTF-8 쓰기 크래시(EC-08) 및 손상 비UTF-8 타겟 파일 UnicodeDecodeError 크래시를 일괄 해결한다.
#   참고 도서: 데이터 중심 어플리케이션 설계 Ch.1·7 (확장성·원자성), 굳코드 배드코드 Ch.4 (Fail-Safe),
#   Code Complete 2 Ch.8·25 (방어적 프로그래밍·성능 전략), 전문가를 위한 파이썬(Fluent Python) Ch.4, 실용주의 프로그래머.
#   참고 표준: POSIX.1-2024 rename(2) 원자성, RFC 3629, RFC 8259 §8.1 (JSON BOM 금지),
#   MITRE CWE-59/CWE-367/CWE-674/CWE-732, OWASP ASVS v5.0 V5.3.2/V14, NIST SP 800-218 SSDF PW.4.
# [동작] umask·원본권한·비정화 0600 및 타겟 심링크 경계를 준수하는 원자적 파일 기록, 64KB 스트리밍 복사,
#   BaseException 안전 원자 하드링크 교체, UTF-32/UTF-16(홀수·접두 바이트 포함)/CP949/JSON 깊이안전 정화를 수행한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_resilience_quality.py (EC-01·FI-1·FI-2·CC-2·CC-4), test_advanced_quality.py, test_security_round5.py로 검증한다.
# [한계] O_NOFOLLOW는 POSIX 환경에서 동작하며, Windows 환경에서는 일반 open으로 폴백한다.
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

from collector.config import GENERATED_TS_LINE_RE, TEXT_LIKE_EXTENSIONS
from collector.path_security import (
    prune_stale_tree,  # noqa: F401
    resolve_atomic_file_mode,
    tighten_file_mode_if_wider,
    validate_write_destination,
)
from collector.redaction import sanitize_json_value, sanitize_public_text
from collector.text_utils import strip_unpaired_surrogates

if TYPE_CHECKING:
    from collector.redaction import CustomRuleInput

_STREAM_CHUNK_BYTES: int = 65536
_ASCII_TEXT_BYTES: frozenset[int] = frozenset({9, 10, 13, *range(32, 127)})


def _open_read_binary(path: Path, nofollow: bool = False) -> BinaryIO:  # ---- 1
    """TOCTOU 심링크 스왑 공격을 커널 수준에서 차단할 수 있는 O_NOFOLLOW 옵션으로 파일을 연다."""
    flags = os.O_RDONLY | (getattr(os, "O_NOFOLLOW", 0) if nofollow else 0)
    file_descriptor = os.open(str(path), flags)
    try:
        return os.fdopen(file_descriptor, "rb")
    except BaseException:
        os.close(file_descriptor)
        raise


def compute_sha256(path: Path) -> str:
    """파일 내용을 64KB 청크 단위로 읽어 SHA-256 앞 16자리를 반환한다."""
    sha256_hasher = hashlib.sha256()
    with path.open("rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(_STREAM_CHUNK_BYTES), b""):
            sha256_hasher.update(chunk)
    return sha256_hasher.hexdigest()[:16]


def _streams_equal(left_stream: BinaryIO, right_stream: BinaryIO) -> bool:
    """두 바이너리 스트림의 모든 64KB 청크가 바이트 단위로 동일한지 비교한다."""
    while True:
        left_chunk = left_stream.read(_STREAM_CHUNK_BYTES)
        right_chunk = right_stream.read(_STREAM_CHUNK_BYTES)
        if left_chunk != right_chunk:
            return False
        if not left_chunk:
            return True


def _files_have_identical_bytes(left_path: Path, right_path: Path, nofollow_left: bool = False) -> bool:
    """두 일반 파일의 크기와 바이트 내용을 64KB 청크 스트리밍으로 비교한다 (EC-24)."""
    try:
        left_stat = os.lstat(left_path) if nofollow_left else left_path.stat()
        right_stat = right_path.stat()
        if left_stat.st_size != right_stat.st_size:
            return False
        with _open_read_binary(left_path, nofollow=nofollow_left) as left_stream, right_path.open("rb") as right_stream:
            return _streams_equal(left_stream, right_stream)
    except OSError:
        return False


def write_bytes_atomic(path: Path, payload: bytes, mode: int | None = None) -> bool:
    """바이트 페이로드를 임시 파일 작성 후 os.replace로 원자적 기록한다 (내용 동일 시 생략)."""
    validate_write_destination(path)
    target_mode = resolve_atomic_file_mode(mode=mode)
    if path.is_file() and not path.is_symlink():
        with contextlib.suppress(OSError):
            if path.stat().st_size == len(payload) and path.read_bytes() == payload:
                tighten_file_mode_if_wider(path, target_mode)
                return False

    temp_file_path: Path | None = None
    temp_file_descriptor = -1
    try:
        temp_file_descriptor, temp_file_name = tempfile.mkstemp(prefix=".cdc_tmp_", suffix=".tmp", dir=str(path.parent))
        temp_file_path = Path(temp_file_name)
        with os.fdopen(temp_file_descriptor, "wb") as temp_file:
            temp_file_descriptor = -1
            temp_file.write(payload)
        os.chmod(temp_file_path, target_mode)
        os.replace(temp_file_path, path)
    except BaseException:
        _cleanup_temp_artifact(temp_file_descriptor, temp_file_path)
        raise
    return True


def write_text_atomic_if_changed(
    path: Path, content: str, ignore_timestamp_line: bool = False, mode: int | None = None,
) -> bool:
    """텍스트를 서로게이트 정화 후 임시 파일 + os.replace로 원자적 기록한다 (동일 시 생략)."""
    safe_content = strip_unpaired_surrogates(content)
    validate_write_destination(path)
    target_mode = resolve_atomic_file_mode(mode=mode)
    if path.is_file() and not path.is_symlink():
        try:
            existing = path.read_text(encoding="utf-8")
            if existing == safe_content:
                tighten_file_mode_if_wider(path, target_mode)
                return False
            if ignore_timestamp_line and (
                GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", existing, count=1)
                == GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", safe_content, count=1)
            ):
                tighten_file_mode_if_wider(path, target_mode)
                return False
        except (OSError, UnicodeDecodeError):
            pass
    return write_bytes_atomic(path, safe_content.encode(), mode=mode)


def _stream_copy_to_descriptor(source_stream: BinaryIO, target_descriptor: int) -> None:
    """열린 원본 스트림을 64KB 청크 단위로 대상 파일 디스크립터에 복사한다."""
    with os.fdopen(target_descriptor, "wb") as temp_file:
        for chunk in iter(lambda: source_stream.read(_STREAM_CHUNK_BYTES), b""):
            temp_file.write(chunk)


def _cleanup_temp_artifact(temp_file_descriptor: int, temp_file_path: Path | None) -> None:
    """예외 발생 시 임시 파일 디스크립터와 임시 파일 잔여물을 안전하게 회수한다."""
    if temp_file_descriptor >= 0:
        with contextlib.suppress(OSError):
            os.close(temp_file_descriptor)
    if temp_file_path is not None:
        with contextlib.suppress(OSError):
            temp_file_path.unlink()


def _preserve_mtime(path: Path, source_stat: os.stat_result) -> None:
    """원본 파일의 atime/mtime을 예외 억제 하에 사본에 반영한다."""
    with contextlib.suppress(OSError):
        os.utime(path, (source_stat.st_atime, source_stat.st_mtime))


def copy_file_atomic_if_changed(
    source_path: Path, destination_path: Path, nofollow_source: bool = False, mode: int | None = None,
) -> bool:
    """source_path를 64KB 청크 스트리밍으로 destination_path에 원자적 복사한다 (동일 시 생략)."""
    validate_write_destination(destination_path)
    if (
        destination_path.is_file() and not destination_path.is_symlink()
        and _files_have_identical_bytes(source_path, destination_path, nofollow_left=nofollow_source)
    ):
        with contextlib.suppress(OSError):
            source_stat_existing = os.lstat(source_path) if nofollow_source else source_path.stat()
            tighten_file_mode_if_wider(destination_path, resolve_atomic_file_mode(mode=mode, source_mode=source_stat_existing.st_mode))
        return False

    temp_file_path: Path | None = None
    temp_file_descriptor = -1
    try:
        with _open_read_binary(source_path, nofollow=nofollow_source) as source_stream:
            source_stat = os.fstat(source_stream.fileno())
            temp_file_descriptor, temp_file_name = tempfile.mkstemp(prefix=".cdc_tmp_", suffix=".tmp", dir=str(destination_path.parent))
            temp_file_path = Path(temp_file_name)
            descriptor_to_close, temp_file_descriptor = temp_file_descriptor, -1
            _stream_copy_to_descriptor(source_stream, descriptor_to_close)
        os.chmod(temp_file_path, resolve_atomic_file_mode(mode=mode, source_mode=source_stat.st_mode))
        _preserve_mtime(temp_file_path, source_stat)
        os.replace(temp_file_path, destination_path)
    except BaseException:
        _cleanup_temp_artifact(temp_file_descriptor, temp_file_path)
        raise
    return True


def atomic_hardlink_or_copy(source_path: Path, destination_path: Path) -> None:  # ---- 2
    """임시 경로에 하드링크 생성 후 os.replace로 원자적 교체하며, 실패(EXDEV 등) 시 원자 복사로 폴백한다."""
    if not source_path.is_file():
        return
    validate_write_destination(destination_path)
    if not destination_path.is_symlink() and destination_path.is_file():
        with contextlib.suppress(OSError):
            if os.path.samefile(source_path, destination_path):
                return

    temp_file_path: Path | None = None
    temp_file_descriptor = -1
    try:
        temp_file_descriptor, temp_file_name = tempfile.mkstemp(prefix=".cdc_tmp_lnk_", suffix=".tmp", dir=str(destination_path.parent))
        temp_file_path = Path(temp_file_name)
        os.close(temp_file_descriptor)
        temp_file_descriptor = -1
        temp_file_path.unlink()
        os.link(source_path, temp_file_path)
        os.replace(temp_file_path, destination_path)
    except OSError:
        _cleanup_temp_artifact(temp_file_descriptor, temp_file_path)
        copy_file_atomic_if_changed(source_path, destination_path)
    except BaseException:
        _cleanup_temp_artifact(temp_file_descriptor, temp_file_path)
        raise


def _try_decode_without_nul(source_bytes: bytes, encoding: str) -> str | None:
    """지정 인코딩으로 디코딩해 NUL 문자가 없을 때만 텍스트를 반환한다."""
    with contextlib.suppress(UnicodeDecodeError):
        decoded = source_bytes.decode(encoding)
        if "\x00" not in decoded:
            return decoded
    return None


def _count_wide_endian_hits(source_bytes: bytes, stride: int) -> tuple[int, int]:
    """주어진 stride(2 또는 4)에서 UTF-16/32 LE·BE ASCII 문자 분포 적중 횟수를 계산한다."""
    pad = b"\x00" * (stride - 1)
    little_endian_hits, big_endian_hits = 0, 0
    for offset in range(0, len(source_bytes), stride):
        if source_bytes[offset] in _ASCII_TEXT_BYTES and source_bytes[offset + 1 : offset + stride] == pad:
            little_endian_hits += 1
        elif source_bytes[offset : offset + stride - 1] == pad and source_bytes[offset + stride - 1] in _ASCII_TEXT_BYTES:
            big_endian_hits += 1
    return little_endian_hits, big_endian_hits


def _select_wide_encoding(
    little_endian_hits: int, big_endian_hits: int, min_hits: int, endian_pair: tuple[str, str],
) -> str:
    """LE/BE 적중 수와 임계치를 비교해 우세 인코딩명을 반환한다."""
    little_endian_encoding, big_endian_encoding = endian_pair
    if little_endian_hits >= min_hits and little_endian_hits > big_endian_hits:
        return little_endian_encoding
    return big_endian_encoding if big_endian_hits >= min_hits and big_endian_hits > little_endian_hits else ""


def _decode_shifted_utf16(source_bytes: bytes) -> str | None:
    """선행/후행 1바이트로 정렬이 밀린 홀수·접두 UTF-16LE/BE 바이트열을 복원한다."""
    byte_len = len(source_bytes)
    if byte_len < 6:
        return None
    for prefix_len, suffix_len in (((1, 0), (0, 1)) if byte_len % 2 == 1 else ((1, 1),)):
        core_bytes = source_bytes[prefix_len : byte_len - suffix_len]
        little_hits, big_hits = _count_wide_endian_hits(core_bytes, 2)
        min_hits = max(4, ((len(core_bytes) // 2) + 1) // 2)
        selected = _select_wide_encoding(little_hits, big_hits, min_hits, ("utf-16-le", "utf-16-be"))
        decoded_core = _try_decode_without_nul(core_bytes, selected) if selected else None
        if decoded_core is not None:
            prefix_text = source_bytes[:prefix_len].decode("utf-8", errors="replace") if prefix_len else ""
            suffix_text = source_bytes[byte_len - suffix_len :].decode("utf-8", errors="replace") if suffix_len else ""
            return prefix_text + decoded_core + suffix_text
    return None


def _decode_bomless_wide_text(source_bytes: bytes, strict_ratio: bool) -> str | None:
    """BOM 없는 UTF-32LE/BE·UTF-16LE/BE(홀수/접두 바이트 포함) 텍스트를 NUL 분포로 판별해 디코딩한다."""
    byte_len = len(source_bytes)
    if b"\x00" not in source_bytes or byte_len < 4:
        return None
    for stride, le_name, be_name in ((4, "utf-32-le", "utf-32-be"), (2, "utf-16-le", "utf-16-be")):
        if byte_len < stride * 2 or byte_len % stride != 0:
            continue
        little_endian_hits, big_endian_hits = _count_wide_endian_hits(source_bytes, stride)
        min_hits = max(2, ((byte_len // stride) + 1) // 2) if strict_ratio else 2
        selected_encoding = _select_wide_encoding(little_endian_hits, big_endian_hits, min_hits, (le_name, be_name))
        decoded = _try_decode_without_nul(source_bytes, selected_encoding) if selected_encoding else None
        if decoded is not None:
            return decoded
    return _decode_shifted_utf16(source_bytes)


def _decode_wide_bom_text(source_bytes: bytes) -> str | None:
    """UTF-32/UTF-16 BOM 접두 바이트열을 BOM(U+FEFF)이 제거된 텍스트로 디코딩한다 (RFC 8259 §8.1)."""
    bom_specs = (((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"), 4, "utf-32"), ((b"\xff\xfe", b"\xfe\xff"), 2, "utf-16"))
    for boms, stride, encoding in bom_specs:
        if source_bytes.startswith(boms) and len(source_bytes) % stride == 0:
            decoded = _try_decode_without_nul(source_bytes, encoding)
            if decoded is not None:
                return decoded
    return None


def _decode_non_utf8_text(source_bytes: bytes, file_extension: str) -> str | None:
    """BOM 없는 UTF-16/UTF-32(비엄격) 및 CP949 텍스트를 안전하게 디코딩한다."""
    if file_extension not in TEXT_LIKE_EXTENSIONS:
        return None
    bomless = _decode_bomless_wide_text(source_bytes, strict_ratio=False)
    if bomless is not None:
        return bomless
    return _try_decode_without_nul(source_bytes, "cp949") if b"\x00" not in source_bytes else None


def _decode_utf8_or_bomless(source_bytes: bytes, file_extension: str) -> str | None:
    """UTF-32/UTF-16 BOM을 우선 제거 디코딩하고, 이어 무-BOM UTF-16/UTF-32와 UTF-8을 시도한다."""
    bom_decoded = _decode_wide_bom_text(source_bytes)
    if bom_decoded is not None:
        return bom_decoded
    if file_extension in TEXT_LIKE_EXTENSIONS and b"\x00" in source_bytes:
        bomless = _decode_bomless_wide_text(source_bytes, strict_ratio=True)
        if bomless is not None:
            return bomless
    with contextlib.suppress(UnicodeDecodeError):
        return source_bytes.decode("utf-8")
    return None


def _sanitize_non_utf8_bytes(  # ---- 3
    source_bytes: bytes, file_extension: str, custom_rules: CustomRuleInput,
    stats: dict[str, int], home_dir: Path | None = None,
) -> bytes:
    """비UTF-8 파일의 UTF-16/CP949/혼재 ASCII 시크릿을 정화해 우회 유출을 원천 차단한다 (EC-01)."""
    decoded_text = _decode_non_utf8_text(source_bytes, file_extension)
    if decoded_text is not None:
        return sanitize_public_text(decoded_text, custom_rules=custom_rules, stats=stats, home_dir=home_dir).encode()

    surrogate_decoded = source_bytes.decode("utf-8", errors="surrogateescape")
    sanitized_surrogate = sanitize_public_text(
        surrogate_decoded, custom_rules=custom_rules, stats=stats, preserve_surrogates=True, home_dir=home_dir
    )
    if sanitized_surrogate != surrogate_decoded:
        stats["NON_UTF8_REDACTED"] = stats.get("NON_UTF8_REDACTED", 0) + 1
    return sanitized_surrogate.encode("utf-8", errors="surrogateescape")


def _stream_sanitize_jsonl_streams(
    raw_stream: BinaryIO, temp_out: BinaryIO, custom_rules: CustomRuleInput,
    stats: dict[str, int], home_dir: Path | None,
) -> None:
    """바이너리 입력 스트림의 UTF-8 JSONL 행을 한 줄씩 정화해 출력 스트림에 기록한다."""
    for raw_line in raw_stream:
        if b"\x00" in raw_line:
            raise UnicodeDecodeError("utf-8", raw_line, 0, 1, "embedded nul")
        decoded_line = raw_line.decode("utf-8").strip()
        if decoded_line:
            sanitized_line = _sanitize_single_jsonl_line(decoded_line, custom_rules, stats, home_dir)
            temp_out.write((sanitized_line + "\n").encode())


def _sanitize_jsonl_streaming(
    source_path: Path, destination_path: Path, custom_rules: CustomRuleInput,
    stats: dict[str, int], nofollow_source: bool = False, home_dir: Path | None = None,
) -> bool:
    """JSONL 파일을 라인 스트리밍으로 정화해 대용량 메모리 폭발을 방지하며 변경 시에만 원자 교체한다 (EC-24)."""
    validate_write_destination(destination_path)
    temp_file_path: Path | None = None
    temp_file_descriptor = -1
    try:
        temp_file_descriptor, temp_file_name = tempfile.mkstemp(prefix=".cdc_tmp_", suffix=".tmp", dir=str(destination_path.parent))
        temp_file_path = Path(temp_file_name)
        descriptor_to_close, temp_file_descriptor = temp_file_descriptor, -1
        with _open_read_binary(source_path, nofollow=nofollow_source) as raw_stream, os.fdopen(descriptor_to_close, "wb") as temp_out:
            source_mode = os.fstat(raw_stream.fileno()).st_mode
            _stream_sanitize_jsonl_streams(raw_stream, temp_out, custom_rules, stats, home_dir)
        target_mode = resolve_atomic_file_mode(source_mode=source_mode)
        if destination_path.is_file() and not destination_path.is_symlink() and _files_have_identical_bytes(temp_file_path, destination_path):
            tighten_file_mode_if_wider(destination_path, target_mode)
            temp_file_path.unlink()
            return False
        os.chmod(temp_file_path, target_mode)
        os.replace(temp_file_path, destination_path)
        return True
    except BaseException:
        _cleanup_temp_artifact(temp_file_descriptor, temp_file_path)
        raise


def _sanitize_single_jsonl_line(
    line_text: str, custom_rules: CustomRuleInput, stats: dict[str, int], home_dir: Path | None,
) -> str:
    """JSONL 단일 행을 구조 보존 정화한다 (깊은 중첩 RecursionError 시 텍스트 정화로 폴백)."""
    try:
        parsed = json.loads(line_text)
        return json.dumps(sanitize_json_value(parsed, custom_rules, stats, home_dir=home_dir), ensure_ascii=False)
    except (json.JSONDecodeError, RecursionError):
        return sanitize_public_text(line_text, custom_rules=custom_rules, stats=stats, home_dir=home_dir)


def sanitize_collected_file(
    source_path: Path, destination_path: Path, custom_rules: CustomRuleInput, stats: dict[str, int],
    is_self_script: bool = False, nofollow_source: bool = False, home_dir: Path | None = None,
) -> None:
    """원본 무수정 상태에서 파일 형식(JSONL/JSON/텍스트/비UTF-8)별 다계층 정화 사본을 원자 기록한다."""
    if is_self_script:
        copy_file_atomic_if_changed(source_path, destination_path, nofollow_source=nofollow_source)
        return
    file_extension = source_path.suffix.lower()
    if file_extension == ".jsonl":
        try:
            _sanitize_jsonl_streaming(source_path, destination_path, custom_rules, stats, nofollow_source, home_dir)
            return
        except UnicodeDecodeError:
            pass
    with _open_read_binary(source_path, nofollow=nofollow_source) as source_stream:
        source_stat, source_bytes = os.fstat(source_stream.fileno()), source_stream.read()
    target_mode = resolve_atomic_file_mode(source_mode=source_stat.st_mode)
    raw_text = _decode_utf8_or_bomless(source_bytes, file_extension)
    if raw_text is None:
        sanitized_bytes = _sanitize_non_utf8_bytes(source_bytes, file_extension, custom_rules, stats, home_dir)
        if write_bytes_atomic(destination_path, sanitized_bytes, mode=target_mode):
            _preserve_mtime(destination_path, source_stat)
        return
    if file_extension == ".json":
        with contextlib.suppress(json.JSONDecodeError, RecursionError):
            cleaned_json = sanitize_json_value(json.loads(raw_text.removeprefix("\ufeff")), custom_rules, stats, home_dir=home_dir)
            write_text_atomic_if_changed(destination_path, json.dumps(cleaned_json, ensure_ascii=False, indent=2) + "\n", mode=target_mode)
            return
    cleaned_text = sanitize_public_text(raw_text, custom_rules=custom_rules, stats=stats, home_dir=home_dir)
    if write_text_atomic_if_changed(destination_path, cleaned_text, mode=target_mode):
        _preserve_mtime(destination_path, source_stat)


# ======== 노트 ========
# 1 O_NOFOLLOW TOCTOU 방어
#   설명: 스캔 직후 원본 파일이 외부 시크릿 심링크로 스왑되더라도 커널이 ELOOP로 읽기를 거부한다(CC-2).
#   관련: MITRE CWE-367, POSIX.1-2024 open(2)
#   개념: TOCTOU 방어, O_NOFOLLOW
# 2 POSIX 원자적 하드링크 교체
#   설명: 기존 dst.unlink() -> os.link()는 파일이 일시 소멸하는 경쟁 창이 있었다(EC-17, CC-4).
#     임시 경로에 os.link() 후 os.replace()로 교체하고 BaseException에서도 임시 링크를 회수한다.
#   관련: POSIX.1-2024 rename(2) atomicity, 데이터 중심 어플리케이션 설계 Ch.7, clig.dev
#   개념: 원자적 교체, BaseException 정리
# 3 비UTF-8 파일 정화 우회 차단
#   설명: UTF-32/UTF-16 BOM(U+FEFF 제거, RFC 8259 §8.1) -> 무-BOM UTF-32/UTF-16 -> CP949 -> surrogateescape 정화(EC-01).
#   관련: 굳코드 배드코드 Ch.4 (Fail-Safe), NIST SP 800-218 (SSDF PW.4), RFC 3629, RFC 8259 §8.1
#   개념: Fail-Safe 인코딩 판별, 시크릿 정화 우회 차단
