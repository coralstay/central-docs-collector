# ---
# title: collector/text_utils.py
# description: 유니코드 NFC/서로게이트 정화, 타임스탬프 파서, 프로젝트 경로 정규화, 240B 평탄 파일명 생성 순수 도메인 모듈 (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] macOS NFD 한글 불일치, RFC 8259 짝 없는 서로게이트 크래시(EC-08), bool/inf/μs 타임스탬프 오파싱(EC-22),
#   Path Traversal 파일명 검증(EC-04), 240B 평탄 파일명 절단, Claude 사용자 텍스트 중복 추출을
#   Path.home() 등 OS 부작용이 전혀 없는 순수 L1 도메인 계층으로 격리한다.
#   참고 도서: 전문가를 위한 파이썬(Fluent Python) Ch.4 (텍스트와 바이트), Code Complete 2 Ch.8·11 (방어적 경계·명확한 명명),
#   굳코드 배드코드 Ch.4 (오류 방지), 읽기 쉬운 코드 Ch.2-3, 만들면서 배우는 클린아키텍처 Ch.2-4.
#   참고 표준: RFC 3629 §4 (UTF-8 서로게이트 금지), RFC 8259 §8.2 (JSON 유니코드),
#   POSIX Pathname 규약, Python 3.9 datetime.timezone.utc, ISO/IEC 25010:2023.
# [동작] 외부 OS/파일시스템/Path.home()/서브프로세스 호출 없이 순수 문자열·경로·시각·메시지 변환 함수를 제공한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_mutation_quality.py (변이 테스트), test_resilience_quality.py (EC-04·EC-22),
#   test_advanced_quality.py (L0/L1 무-I/O 경계 피트니스)로 검증한다.
# [한계] 실행 호스트 홈 디렉터리(home_dir)는 호출자(L2/L3 어댑터)가 명시 주입해야 홈 접두사 축약이 적용된다.
from __future__ import annotations

import contextlib
import hashlib
import math
import re
import unicodedata
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from collector.config import MAX_FLAT_FILENAME_BYTES, UUID_DIR_RE

UTC = timezone.utc
SURROGATE_RE: re.Pattern[str] = re.compile(r"[\ud800-\udfff]")


def strip_unpaired_surrogates(text: str) -> str:  # ---- 1
    """RFC 3629/8259에 위배되는 짝 없는 UTF-16 서로게이트(U+D800~U+DFFF)를 U+FFFD로 치환한다."""
    if not text or text.isascii():
        return text
    return SURROGATE_RE.sub("\ufffd", text)


def normalize_unicode_nfc(text: str) -> str:
    """macOS NFD 한글과 Python NFC 문자열 차이를 NFC로 통일하고 짝 없는 서로게이트를 정화한다."""
    if not text or text.isascii():
        return text
    cleaned_text = strip_unpaired_surrogates(text)
    return unicodedata.normalize("NFC", cleaned_text)


def strip_nul_bytes(text: str) -> str:
    """외부 JSONL/매니페스트 경로 문자열에 섞인 NUL 바이트를 제거한다 (EC-14)."""
    return text.replace("\x00", "")


def is_safe_single_filename(filename: str) -> bool:  # ---- 2
    """경로 구분자·상위 이동('..')·NUL 바이트가 없는 단일 파일명인지 검증한다 (EC-04)."""
    if not filename or "\x00" in filename or "/" in filename or "\\" in filename:
        return False
    if filename in {".", ".."}:
        return False
    return Path(filename).name == filename


def extract_claude_user_text(claude_message: object) -> str:
    """Claude user 이벤트의 message 딕셔너리에서 tool_result를 제외한 순수 텍스트만 추출한다 (SSOT)."""
    if not isinstance(claude_message, dict):
        return ""
    content = claude_message.get("content", "")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        texts = [
            str(block.get("text", ""))
            for block in content
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        return "\n".join(text for text in texts if text).strip()
    return ""


def _scale_epoch_to_seconds(numeric_value: float) -> float:
    """나노초/마이크로초/밀리초 단위 숫자 타임스탬프를 초 단위 Unix epoch로 정규화한다 (EC-22)."""
    magnitude = abs(numeric_value)
    if magnitude > 1e17:
        return numeric_value / 1e9
    if magnitude > 1e14:
        return numeric_value / 1e6
    if magnitude > 1e11:
        return numeric_value / 1000.0
    return numeric_value


def _format_epoch_local(epoch_seconds: float) -> tuple[str, float] | None:
    """유효 유한 epoch 초를 로컬 'YYYY-MM-DD HH:MM:SS' 문자열과 함께 반환한다."""
    if isinstance(epoch_seconds, bool) or not math.isfinite(epoch_seconds):
        return None
    with contextlib.suppress(OSError, OverflowError, ValueError):
        formatted = datetime.fromtimestamp(epoch_seconds, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        return formatted, epoch_seconds
    return None


def _parse_numeric_timestamp(raw_timestamp: object) -> tuple[str, float] | None:
    """정수/실수(초·ms·μs·ns) 타임스탬프를 안전하게 파싱한다."""
    if isinstance(raw_timestamp, bool) or not isinstance(raw_timestamp, (int, float)):
        return None
    if not math.isfinite(raw_timestamp):
        return None
    return _format_epoch_local(_scale_epoch_to_seconds(float(raw_timestamp)))


def _parse_iso_timestamp(raw_timestamp: object) -> tuple[str, float] | None:
    """ISO-8601 문자열 타임스탬프를 로컬 시각 문자열과 epoch 초로 변환한다."""
    if not isinstance(raw_timestamp, str):
        return None
    timestamp_text = raw_timestamp.strip()
    if not timestamp_text:
        return None
    with contextlib.suppress(OSError, OverflowError, ValueError):
        if timestamp_text.endswith("Z"):
            timestamp_text = timestamp_text[:-1] + "+00:00"
        parsed_datetime = datetime.fromisoformat(timestamp_text)
        if parsed_datetime.tzinfo is not None:
            parsed_datetime = parsed_datetime.astimezone()
        return parsed_datetime.strftime("%Y-%m-%d %H:%M:%S"), parsed_datetime.timestamp()
    return None


def parse_timestamp(raw_timestamp: object, fallback_mtime: float = 0.0) -> tuple[str, float]:
    """정수/실수(초·ms·μs·ns) 또는 ISO-8601 문자열을 로컬 시각 문자열과 epoch 초로 변환한다."""
    parsed = _parse_numeric_timestamp(raw_timestamp) or _parse_iso_timestamp(raw_timestamp)
    if parsed is not None:
        return parsed
    if isinstance(fallback_mtime, (int, float)) and not isinstance(fallback_mtime, bool) and fallback_mtime > 0:
        fallback_pair = _format_epoch_local(float(fallback_mtime))
        if fallback_pair is not None:
            return fallback_pair
    return "unknown", 0.0


def normalize_project_label(raw_project_path: str, home_dir: Path | None = None) -> str:
    """절대 경로의 명시 주입된 홈 접두사를 '~/'로 축약하고 NFC로 정규화한다."""
    if not raw_project_path:
        return "unknown"
    normalized_project = normalize_unicode_nfc(raw_project_path)
    if home_dir is None:
        return normalized_project
    resolved_home = normalize_unicode_nfc(str(home_dir))
    if normalized_project == resolved_home:
        return "~"
    if normalized_project.startswith(resolved_home + "/"):
        relative_suffix = normalized_project[len(resolved_home):].lstrip("/")
        return f"~/{relative_suffix}" if relative_suffix else "~"
    return normalized_project


def normalize_cursor_project_slug(slug: str, home_dir: Path | None = None) -> str:
    """~/.cursor/projects/<slug> 하이픈 인코딩 디렉터리명을 '~/...' 경로로 정규화한다."""
    normalized_slug_raw = normalize_unicode_nfc(slug)
    if home_dir is None:
        return f"~/.cursor/projects/{normalized_slug_raw}"
    home_parts = [part for part in home_dir.parts if part != "/"]
    home_prefix = "-".join(home_parts).replace("_", "-") + "-"
    normalized_slug_hyphen = normalized_slug_raw.replace("_", "-")
    if normalized_slug_hyphen.startswith(home_prefix):
        remaining_path = normalized_slug_raw[len(home_prefix):]
        return f"~/{remaining_path}" if remaining_path else "~"
    return f"~/.cursor/projects/{normalized_slug_raw}"


def detect_project_name(path: Path, workspace_root: Path) -> str:
    """워크스페이스 파일의 상대 경로 구조로 소속 프로젝트명을 추론한다."""
    try:
        relative_path = path.relative_to(workspace_root)
    except ValueError:
        return normalize_unicode_nfc(path.parent.name or "root")

    parts = [normalize_unicode_nfc(part) for part in relative_path.parts]
    if len(parts) <= 1:
        return normalize_unicode_nfc(workspace_root.name)

    top_level_dir = parts[0]
    if top_level_dir in {"freeride", "toy-project", "dev-tools"} and len(parts) >= 3:
        return f"{top_level_dir}/{parts[1]}"
    if top_level_dir == "coralstay-software-factory" and len(parts) >= 4 and parts[1] == "components":
        return f"{top_level_dir}/{parts[2]}"
    return top_level_dir


def format_size(num_bytes: int) -> str:
    """바이트 단위 파일 크기를 B / KB / MB 문자열로 변환한다."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def _shorten_path_segment(raw_part: str, is_dir_part: bool) -> str:
    """UUID 또는 synced 버킷 디렉터리 세그먼트를 앞 8자리로 축약한다."""
    is_synced_bucket = len(raw_part) == 73 and raw_part.count("-") == 8 and "_" in raw_part
    if is_dir_part and (is_synced_bucket or UUID_DIR_RE.match(raw_part)):
        return raw_part[:8]
    return raw_part.replace(" ", "_")


def build_flat_filename(
    category: str,
    origin_scope: str,
    display_rel_path: str,
    max_bytes: int = MAX_FLAT_FILENAME_BYTES,
    username_masker: Callable[[str], str] | None = None,
) -> str:
    """출처가 드러나는 UTF-8 max_bytes 이하 평탄화 파일명을 결정적으로 생성한다."""
    normalized_rel = normalize_unicode_nfc(display_rel_path)
    clean_rel = normalized_rel.replace("\x00", "").replace("\r", "_").replace("\n", "_")
    clean_rel = clean_rel.removeprefix("~/").lstrip("/")
    clean_rel = clean_rel.replace(".claude/", "claude/").replace(".gemini/", "gemini/")
    if username_masker is not None:
        clean_rel = username_masker(clean_rel)
    if origin_scope.startswith("global-") and not display_rel_path.startswith("~/"):
        clean_rel = f"{origin_scope}/{clean_rel}"

    raw_parts = [part for part in clean_rel.split("/") if part]
    last_index = len(raw_parts) - 1
    normalized_parts = [
        _shorten_path_segment(raw_part, part_index < last_index)
        for part_index, raw_part in enumerate(raw_parts)
    ]

    safe_category = (
        normalize_unicode_nfc(category).replace("/", "_").replace("\x00", "").replace("\r", "_").replace("\n", "_")
    )
    candidate = f"{safe_category}__{'__'.join(normalized_parts)}"
    if len(candidate.encode("utf-8")) <= max_bytes:
        return candidate

    return _truncate_flat_filename(candidate, origin_scope, normalized_rel, max_bytes)


def _truncate_flat_filename(
    candidate: str,
    origin_scope: str,
    normalized_rel: str,
    max_bytes: int,
) -> str:
    """max_bytes 초과 평탄 파일명에 결정적 8자리 해시 접미사와 확장자를 붙여 UTF-8 경계로 절단한다."""
    file_extension = Path(candidate).suffix
    stem = candidate[: len(candidate) - len(file_extension)] if file_extension else candidate
    hash_payload = f"{origin_scope}:{normalized_rel}".encode()
    short_hash = hashlib.sha1(hash_payload).hexdigest()[:8]
    max_extension_bytes = max(0, max_bytes - len(f"~{short_hash}".encode()) - 16)
    safe_extension = file_extension if len(file_extension.encode()) <= max_extension_bytes else ""
    suffix = f"~{short_hash}{safe_extension}"
    if len(suffix.encode()) > max_bytes:
        suffix = suffix.encode()[:max_bytes].decode("utf-8", errors="ignore")
    target_stem_bytes = max(0, max_bytes - len(suffix.encode()))
    safe_stem = stem.encode()[:target_stem_bytes].decode("utf-8", errors="ignore").rstrip("_- ")
    return f"{safe_stem}{suffix}"


# ======== 노트 ========
# 1 RFC 8259 / RFC 3629 서로게이트 정화 경계
#   설명: json.loads()는 "\ud800" 같은 유효 JSON 이스케이프를 짝 없는 서로게이트로 반환하지만
#     UTF-8 인코딩 시 UnicodeEncodeError로 전체 파이프라인이 중단된다(EC-08).
#   관련: RFC 8259 §8.2 (https://www.rfc-editor.org/rfc/rfc8259.txt), RFC 3629 §4
#   개념: UTF-8 서로게이트 정화(Surrogate Sanitization)
# 2 Path Traversal 방어 단일 파일명 검증
#   설명: 손상되거나 조작된 MANIFEST.json의 flat_filename("../../secret")이 target_dir 외부를
#     삭제하지 못하도록 단일 세그먼트 불변식을 강제한다(EC-04).
#   관련: CWE-22, Code Complete 2 Ch.8 (방어적 프로그래밍)
#   개념: 단일 세그먼트 파일명 불변식(Single-Segment Filename Invariant)
