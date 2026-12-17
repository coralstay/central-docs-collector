# ---
# title: collector/env_paths.py
# description: OS 홈·XDG 환경변수·임시 락 경로·저장소 기준 경로 해석 및 L2 호스트 홈 어댑터 (L2 Infra)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 L0 collector/paths.py가 os·tempfile·Path.home() 및 진입점·테스트 파일명을 직접 품어
#   L0/L1 무-I/O 경계를 침식했다. OS/환경변수/XDG/저장소 루트 경로 해석을 L2 인프라 계층으로 격리하고,
#   주입 가능한 env 매핑을 통해 격리 컨텍스트로 호스트 XDG_CONFIG_HOME이 누출되는 결함을 차단한다.
#   참고 도서: 만들면서 배우는 클린아키텍처 Ch.3-4 (Ports & Adapters), 클린 소프트웨어 Ch.11 (DIP),
#   소프트웨어 아키텍처 The Hard Parts (SSOT·모듈성), 실용주의 프로그래머 (DRY).
#   참고 표준: Freedesktop XDG Base Directory Specification (https://specifications.freedesktop.org/basedir-spec/latest/),
#   MITRE CWE-59/CWE-367/CWE-732, ISO/IEC 25010:2023 (Modularity·Testability), dev-toolchain decision-26.
# [동작] 저장소 루트·패키지·진입점·라이선스·단위테스트 경로와 기본 AI 홈 경로를 정의하고,
#   env 매핑 인자를 수용하는 XDG·정화 사전·사용자 격리 배타 락 경로 해석기 및 호스트 홈 주입 어댑터를 제공한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (XDG·격리 컨텍스트·L0/L1 경계), test_security_round5.py (launchd 락 경로 회귀)로 검증한다.
# [한계] 디렉터리 생성이나 파일 기록은 수행하지 않으며 OS 경로 해석만 담당한다.
from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from collector.buckets import resolve_repo_bucket
from collector.config import MAX_FLAT_FILENAME_BYTES
from collector.markdown import to_masked_file_uri
from collector.paths import (
    LAUNCH_AGENTS_REL_PARTS,
    LAUNCHD_LOGS_REL_PARTS,
    REDACTION_CONFIG_REL_PARTS,
    compute_target_lock_filename,
)
from collector.redaction import (
    mask_home_username,
    sanitize_json_value,
    sanitize_public_text,
)
from collector.text_utils import (
    build_flat_filename,
    normalize_cursor_project_slug,
    normalize_project_label,
)

if TYPE_CHECKING:
    from collector.redaction import CustomRuleInput

COLLECTOR_PACKAGE_DIR: Path = Path(__file__).resolve().parent
REPO_ROOT: Path = COLLECTOR_PACKAGE_DIR.parent
ENTRYPOINT_SCRIPT: Path = REPO_ROOT / "central-docs-collector.py"
LICENSE_PATH: Path = REPO_ROOT / "LICENSE"
UNITTEST_PATH: Path = REPO_ROOT / "test_central_docs_collector.py"

DEFAULT_WORKSPACE_DIR: Path = Path.home() / "githubs"
DEFAULT_TARGET_DIR: Path = DEFAULT_WORKSPACE_DIR.parent / "central-docs"
CLAUDE_HOME: Path = Path.home() / ".claude"
GEMINI_HOME: Path = Path.home() / ".gemini"
CODEX_HOME: Path = Path.home() / ".codex"
CURSOR_HOME: Path = Path.home() / ".cursor"
LAUNCH_AGENTS_DIR: Path = Path.home().joinpath(*LAUNCH_AGENTS_REL_PARTS)
LAUNCHD_LOGS_DIR: Path = Path.home().joinpath(*LAUNCHD_LOGS_REL_PARTS)
REDACTION_CONFIG_PATH: Path = Path.home().joinpath(*REDACTION_CONFIG_REL_PARTS)


def get_home_dir() -> Path:
    """현재 실행 사용자의 홈 디렉터리 경로를 반환한다."""
    return Path.home()


def resolve_xdg_dir(
    env_var_name: str,
    default_relative_path: str,
    env: Mapping[str, str] | None = None,
    home_dir: Path | None = None,
) -> Path:  # ---- 1
    """XDG 환경변수가 비어 있지 않은 절대경로일 때만 채택하고, 아니면 홈 기본 하위 경로를 반환한다."""
    source_env = os.environ if env is None else env
    raw_value = str(source_env.get(env_var_name, "")).strip()
    if raw_value and os.path.isabs(raw_value):
        return Path(raw_value)
    effective_home = home_dir if home_dir is not None else get_home_dir()
    return effective_home / default_relative_path


def resolve_redaction_config_path(
    explicit_path: Path | None = None,
    default_path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """사용자 정의 정화 사전 JSON 경로를 명시 인자 > 환경변수 > XDG_CONFIG_HOME > 기본값 순으로 결정한다."""
    if explicit_path is not None:
        return explicit_path
    source_env = os.environ if env is None else env
    env_override = str(source_env.get("CENTRAL_DOCS_REDACTION_FILE", "")).strip()
    if env_override:
        return Path(env_override).expanduser()
    xdg_raw = str(source_env.get("XDG_CONFIG_HOME", "")).strip()
    if xdg_raw and os.path.isabs(xdg_raw):
        return Path(xdg_raw) / "coralstay" / "central-docs-redaction.json"
    return default_path if default_path is not None else REDACTION_CONFIG_PATH


def _is_shared_world_temp_dir(path: Path) -> bool:
    """지정 경로가 다중 사용자 공용 /tmp(또는 /private/tmp)인지 판별한다."""
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return True
    return resolved in {Path("/tmp"), Path("/private/tmp"), Path("/var/tmp"), Path("/private/var/tmp")}


def resolve_target_lock_path(target_dir: Path, env: Mapping[str, str] | None = None) -> Path:  # ---- 2
    """대상 target_dir에 대응하는 사용자 격리 배타 락 파일 경로를 결정한다(공용 /tmp 회피)."""
    source_env = os.environ if env is None else env
    lock_filename = compute_target_lock_filename(str(target_dir.resolve()))
    runtime_env = str(source_env.get("XDG_RUNTIME_DIR", "")).strip()
    if runtime_env and os.path.isabs(runtime_env):
        return Path(runtime_env) / "central-docs-locks" / lock_filename
    temp_dir_env = str(source_env.get("TMPDIR", "")).strip()
    if temp_dir_env and os.path.isabs(temp_dir_env) and not _is_shared_world_temp_dir(Path(temp_dir_env)):
        return Path(temp_dir_env) / f"central-docs-locks-{os.getuid()}" / lock_filename
    home_env = str(source_env.get("HOME", "")).strip()
    effective_home = Path(home_env) if (home_env and os.path.isabs(home_env)) else get_home_dir()
    state_dir = resolve_xdg_dir("XDG_STATE_HOME", ".local/state", env=source_env, home_dir=effective_home)
    return state_dir / "coralstay" / "central-docs-locks" / lock_filename


def mask_home_username_with_host(text: str, for_uri: bool = False) -> str:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 mask_home_username에 주입한다."""
    return mask_home_username(text, for_uri=for_uri, home_dir=get_home_dir())


def sanitize_public_text_with_host(
    text: str,
    custom_rules: CustomRuleInput | None = None,
    stats: dict[str, int] | None = None,
) -> str:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 sanitize_public_text에 주입한다."""
    return sanitize_public_text(text, custom_rules=custom_rules, stats=stats, home_dir=get_home_dir())


def sanitize_json_value_with_host(
    json_value: object,
    custom_rules: CustomRuleInput,
    stats: dict[str, int],
) -> object:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 sanitize_json_value에 주입한다."""
    return sanitize_json_value(json_value, custom_rules=custom_rules, stats=stats, home_dir=get_home_dir())


def to_masked_file_uri_with_host(path_or_str: Path | str) -> str:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 to_masked_file_uri에 주입한다."""
    return to_masked_file_uri(path_or_str, home_dir=get_home_dir())


def normalize_project_label_with_host(raw_project_path: str) -> str:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 normalize_project_label에 주입한다."""
    return normalize_project_label(raw_project_path, home_dir=get_home_dir())


def normalize_cursor_project_slug_with_host(slug: str) -> str:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 normalize_cursor_project_slug에 주입한다."""
    return normalize_cursor_project_slug(slug, home_dir=get_home_dir())


def resolve_repo_bucket_with_host(project: str, display_rel_path: str, known_repos: set[str]) -> str:
    """호스트 홈 디렉터리를 L2에서 해석해 L1 resolve_repo_bucket에 주입한다."""
    return resolve_repo_bucket(project, display_rel_path, known_repos, home_dir=get_home_dir())


def build_flat_filename_with_host(
    category: str,
    origin_scope: str,
    display_rel_path: str,
    max_bytes: int = MAX_FLAT_FILENAME_BYTES,
) -> str:
    """호스트 홈 마스커를 결합해 L1 build_flat_filename을 호출한다."""
    return build_flat_filename(
        category, origin_scope, display_rel_path, max_bytes=max_bytes, username_masker=mask_home_username_with_host
    )


# ======== 노트 ========
# 1 XDG 절대경로 검증
#   설명: Freedesktop XDG Base Directory Specification은 상대경로 XDG_* 값을 무효로 규정한다.
#     os.path.isabs() 검증으로 상대경로 오염을 차단한다(audit-bin-and-cross-repo-cli EC-17).
#   관련: https://specifications.freedesktop.org/basedir-spec/latest/
#   개념: XDG Base Directory, 절대경로 불변식
# 2 타겟 외부 사용자 격리 락 경로 (공용 /tmp 예측 경로 차단)
#   설명: target_dir 내부에 락 파일을 두면 Git 스냅샷·바이트 멱등성·읽기 전용 타겟(0555)을 오염시킬 수 있다.
#     launchd 등 XDG_RUNTIME_DIR·TMPDIR 미설정 환경에서도 공용 /tmp 대신 $HOME/.local/state 하위를 사용한다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.7, MITRE CWE-59/CWE-367/CWE-732, POSIX.1-2024 fcntl/flock
#   개념: 락 경로 격리, 사용자 전용 상태 디렉터리, 바이트 멱등성
