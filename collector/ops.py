# ---
# title: collector/ops.py
# description: 로컬 Git 스냅샷·원격 push, argv 안전 macOS 알림, 원자적 launchd 에이전트 관리, 키워드 검색, 자체 테스트 실행기 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 운영 유틸리티의 AppleScript 인젝션 위험(EC-11), 비원자 plist/.gitignore 기록(EC-17),
#   git push TimeoutExpired 미포착 크래시(EC-20), 키워드 검색·로그 읽기 PermissionError 크래시(EC-13),
#   LAUNCHD_LABEL 하드코딩 브리지 무시 결함 및 print_launchd_status CC=16을 일괄 해결한다.
#   참고 도서: 실용주의 프로그래머 (보안 기본원칙), Code Complete 2 Ch.8 (방어적 프로그래밍),
#   리팩터링 2판 (Extract Function·Facade/Seam 보존), Efficient Linux at the Command Line.
#   참고 표준: CWE-78 (OS Command/Script Injection), POSIX.1-2024, clig.dev, ISO/IEC 25010:2023.
# [동작] RuntimeContext.launchd_label을 준수하는 launchd 설치/해제/상태점검, Git 스냅샷 커밋/push(타임아웃 보호),
#   osascript argv 분리 알림, MANIFEST/프롬프트/L4 궤적 통합 키워드 검색, unittest 자체 검증을 수행한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (LAUNCHD_LABEL 브리지),
#   test_resilience_quality.py (FI-2·EC-11·EC-20)로 검증한다.
# [한계] launchd 관리 및 알림은 macOS(darwin) 전용이며, 비-darwin 환경에서는 안전 오류/경고를 반환한다.
from __future__ import annotations

import contextlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

from collector.env_paths import ENTRYPOINT_SCRIPT, UNITTEST_PATH
from collector.filesystem import write_bytes_atomic, write_text_atomic_if_changed
from collector.io_adapters import iter_jsonl_dicts
from collector.pipe_render import (
    emit_find_pipe_error,
    emit_find_pipe_result,
    emit_launchd_pipe_status,
    is_pipe_format,
)
from collector.redaction import sanitize_public_text
from collector.runtime import RuntimeContext
from collector.text_utils import format_size, normalize_unicode_nfc

_GIT_OP_TIMEOUT_SECONDS: float = 30.0
_GIT_SAFE_CONFIG_ARGS: tuple[str, ...] = ("--no-pager", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false")


def _run_git_command(git_bin: str, target_dir: Path, args: list[str]) -> subprocess.CompletedProcess[str] | None:
    """지정된 타임아웃 내에서 훅·fsmonitor가 비활성화된 git 서브프로세스를 실행한다 (EC-20, CWE-78)."""
    try:
        return subprocess.run(
            [git_bin, "-C", str(target_dir), *_GIT_SAFE_CONFIG_ARGS, *args],
            capture_output=True, text=True, check=False, timeout=_GIT_OP_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _ensure_local_git_repo(git_bin: str, target_dir: Path) -> None:
    """target_dir에 비대화형 로컬 Git 저장소와 .gitignore를 원자적으로 초기화한다."""
    if not (target_dir / ".git").exists():
        _run_git_command(git_bin, target_dir, ["init", "-b", "main"])
        _run_git_command(git_bin, target_dir, ["config", "commit.gpgsign", "false"])
        _run_git_command(git_bin, target_dir, ["config", "user.name", "central-docs-snapshot"])
        _run_git_command(git_bin, target_dir, ["config", "user.email", "central-docs@local"])

    gitignore_path = target_dir / ".gitignore"
    if not gitignore_path.exists():
        write_text_atomic_if_changed(gitignore_path, ".DS_Store\n._*\n.central-docs.lock\n")


def _push_to_origin_remote(git_bin: str, target_dir: Path, runtime_context: RuntimeContext | None = None) -> None:
    """origin 원격이 설정되어 있으면 훅 비활성화·타임아웃 보호 하에 HEAD를 push하고 오류 출력 토큰을 정화한다."""
    remote_check = _run_git_command(git_bin, target_dir, ["remote", "get-url", "origin"])
    if remote_check is None or remote_check.returncode != 0 or not remote_check.stdout.strip():
        print("ℹ️ --git-push 생략: origin 원격 저장소가 아직 설정되지 않았습니다 (Private 원격 연결 권장).")
        return
    push_result = _run_git_command(git_bin, target_dir, ["push", "--no-verify", "-u", "origin", "HEAD"])
    if push_result is None:
        print("⚠️ 원격 push 타임아웃 또는 실행 실패 (로컬 스냅샷은 유지됨)")
        return
    if push_result.returncode == 0:
        print("☁️ 원격 백업 push 완료 (origin)")
        return
    error_lines = (push_result.stderr or push_result.stdout).strip().splitlines()[:1]
    raw_error = error_lines[0] if error_lines else "unknown error"
    home_dir = runtime_context.home_dir if runtime_context is not None else None
    safe_error = sanitize_public_text(raw_error, home_dir=home_dir)
    print(f"⚠️ 원격 push 실패 (로컬 스냅샷은 유지됨): {safe_error}")


def commit_local_git_snapshot(
    target_dir: Path, file_count: int, prompt_count: int, commit_count: int,
    push_remote: bool = False, runtime_context: RuntimeContext | None = None,
) -> bool:
    """중앙 저장소에 변경 사항이 있을 때만 로컬 Git 스냅샷을 커밋하고 선택적 push를 수행한다."""
    git_bin = shutil.which("git")
    if not git_bin:
        return False

    effective_context = runtime_context or RuntimeContext()
    _ensure_local_git_repo(git_bin, target_dir)
    _run_git_command(git_bin, target_dir, ["add", "-A"])
    git_status_result = _run_git_command(git_bin, target_dir, ["status", "--porcelain"])

    committed = False
    if git_status_result is not None and git_status_result.stdout.strip():
        now_str = effective_context.current_local_timestamp("%Y-%m-%d %H:%M")
        commit_message = f"snapshot: {now_str} (files={file_count}, prompts={prompt_count}, git_commits={commit_count})"
        commit_args = [
            "-c", "commit.gpgsign=false", "-c", "user.name=central-docs-snapshot",
            "-c", "user.email=central-docs@local", "commit", "--no-verify", "-m", commit_message,
        ]
        commit_result = _run_git_command(git_bin, target_dir, commit_args)
        committed = commit_result is not None and commit_result.returncode == 0

    if push_remote:
        _push_to_origin_remote(git_bin, target_dir, runtime_context=effective_context)
    return committed


def send_macos_notification(title: str, message: str) -> None:  # ---- 1
    """--notify 활성 시 argv 분리 전달로 AppleScript 인젝션 없이 macOS 알림을 전송한다 (EC-11)."""
    if sys.platform != "darwin":
        return
    osascript_bin = shutil.which("osascript")
    if not osascript_bin:
        return
    safe_title = title.replace("\r", " ").replace("\n", " ")[:120]
    safe_message = message.replace("\r", " ").replace("\n", " ")[:200]
    script_argv = [
        osascript_bin, "-e", "on run argv",
        "-e", "display notification (item 1 of argv) with title (item 2 of argv)",
        "-e", "end run", "--", safe_message, safe_title,
    ]
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(script_argv, capture_output=True, text=True, check=False, timeout=5, stdin=subprocess.DEVNULL)


def _build_launchd_plist_data(
    label: str, program_args: list[str], interval_seconds: int, effective_context: RuntimeContext,
) -> dict[str, object]:
    """macOS LaunchAgent plist 딕셔너리 페이로드를 조립한다."""
    home_str = str(effective_context.home_dir)
    return {
        "Label": label, "ProgramArguments": program_args,
        "StartInterval": int(interval_seconds), "RunAtLoad": True, "ProcessType": "Background",
        "StandardOutPath": str(effective_context.launchd_logs_dir / "central-docs.log"),
        "StandardErrorPath": str(effective_context.launchd_logs_dir / "central-docs.err.log"),
        "EnvironmentVariables": {
            "HOME": home_str, "LANG": "ko_KR.UTF-8", "LC_ALL": "ko_KR.UTF-8", "PYTHONUTF8": "1",
            "PATH": f"{home_str}/githubs/bin:{home_str}/.asdf/shims:/opt/homebrew/bin:/usr/bin:/bin",
        },
    }


def install_launchd_agent(  # ---- 2
    interval_seconds: int = 10800, git_push: bool = False, notify: bool = False,
    runtime_context: RuntimeContext | None = None,
) -> Path:
    """macOS LaunchAgent plist를 원자적으로 기록하고 launchctl bootstrap으로 등록한다 (EC-17)."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS(darwin) 환경에서만 --install-launchd를 지원합니다.")
    if interval_seconds < 60:
        raise ValueError(f"launchd 실행 주기(--launchd-interval)는 최소 60초 이상이어야 합니다: {interval_seconds}")

    effective_context = runtime_context or RuntimeContext()
    label = effective_context.launchd_label
    effective_context.launch_agents_dir.mkdir(parents=True, exist_ok=True)
    effective_context.launchd_logs_dir.mkdir(parents=True, exist_ok=True)

    bin_shim = effective_context.home_dir / "githubs" / "bin" / "central-docs"
    exec_path = bin_shim if bin_shim.exists() else ENTRYPOINT_SCRIPT
    program_args = [str(exec_path), "--git-snapshot"]
    if notify:
        program_args.append("--notify")
    if git_push:
        program_args.append("--git-push")

    plist_data = _build_launchd_plist_data(label, program_args, interval_seconds, effective_context)
    plist_path = effective_context.launch_agents_dir / f"{label}.plist"
    write_bytes_atomic(plist_path, plistlib.dumps(plist_data, sort_keys=True), mode=0o600)

    domain_target = f"gui/{os.getuid()}"
    service_target = f"{domain_target}/{label}"
    launchctl_bin = shutil.which("launchctl") or "/bin/launchctl"
    subprocess.run([launchctl_bin, "bootout", service_target], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)
    bootstrap_result = subprocess.run(
        [launchctl_bin, "bootstrap", domain_target, str(plist_path)],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL,
    )
    if bootstrap_result.returncode != 0:
        detail = (bootstrap_result.stderr or bootstrap_result.stdout).strip()
        raise RuntimeError(f"launchctl bootstrap 실패 (rc={bootstrap_result.returncode}): {detail}")

    print(f"✅ macOS launchd 에이전트 설치 완료: {plist_path}")
    print(f"   • 라벨      : {label} ({domain_target})")
    print(f"   • 실행 주기 : {interval_seconds:,}초 ({interval_seconds / 3600:.1f}시간) + 로그인 시 즉시 1회(RunAtLoad)")
    print(f"   • 실행 명령 : {' '.join(program_args)}")
    print(f"   • 로그 파일 : {effective_context.launchd_logs_dir / 'central-docs.log'}")
    return plist_path


def uninstall_launchd_agent(runtime_context: RuntimeContext | None = None) -> bool:
    """등록된 macOS LaunchAgent를 해제하고 plist 파일을 삭제한다."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS(darwin) 환경에서만 --uninstall-launchd를 지원합니다.")

    effective_context = runtime_context or RuntimeContext()
    label = effective_context.launchd_label
    service_target = f"gui/{os.getuid()}/{label}"
    launchctl_bin = shutil.which("launchctl") or "/bin/launchctl"
    subprocess.run([launchctl_bin, "bootout", service_target], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)

    plist_path = effective_context.launch_agents_dir / f"{label}.plist"
    if plist_path.is_file():
        plist_path.unlink()
        print(f"🗑️ macOS launchd 에이전트 해제 및 plist 삭제 완료: {plist_path}")
        return True

    print(f"ℹ️ 등록된 plist 파일이 없습니다: {plist_path}")
    return False


def _print_launchd_log_tail(logs_dir: Path) -> None:
    """launchd stdout/stderr 로그 요약을 PermissionError 안전하게 출력한다 (EC-13)."""
    stdout_log = logs_dir / "central-docs.log"
    stderr_log = logs_dir / "central-docs.err.log"
    if stdout_log.is_file():
        try:
            tail_lines = stdout_log.read_text(encoding="utf-8", errors="replace").splitlines()[-3:]
            print(f"  • stdout 로그: {stdout_log} ({format_size(stdout_log.stat().st_size)})")
            for log_line in tail_lines:
                print(f"      {log_line}")
        except OSError:
            print(f"  • stdout 로그: ⚠️ 읽기 권한 없음 ({stdout_log})")
    if stderr_log.is_file():
        try:
            print(f"  • stderr 로그: {stderr_log} ({format_size(stderr_log.stat().st_size)})")
        except OSError:
            print(f"  • stderr 로그: ⚠️ 읽기 권한 없음 ({stderr_log})")


def _print_plist_details(plist_path: Path) -> None:
    """LaunchAgent plist 파일의 주기·명령 메타데이터를 안전하게 출력한다."""
    with contextlib.suppress(OSError, ValueError, plistlib.InvalidFileException), plist_path.open("rb") as plist_handle:
        plist_data = plistlib.load(plist_handle)
        interval = plist_data.get("StartInterval", "unknown")
        program_args_str = " ".join(str(arg) for arg in plist_data.get("ProgramArguments", []))
        print(f"  • 실행 주기  : {interval}초 | RunAtLoad={plist_data.get('RunAtLoad', False)}")
        print(f"  • 실행 명령  : {program_args_str}")


def _query_and_print_launchctl_state(label: str) -> int:
    """launchctl print로 서비스 활성 상태를 출력하고 종료 코드(0/1)를 반환한다."""
    service_target = f"gui/{os.getuid()}/{label}"
    launchctl_bin = shutil.which("launchctl") or "/bin/launchctl"
    launchctl_result = subprocess.run([launchctl_bin, "print", service_target], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)
    if launchctl_result.returncode != 0:
        print(f"  • launchctl  : ⚠️ 미로드 ({service_target})")
        return 1
    lines = launchctl_result.stdout.splitlines()
    state_line = next((line.strip() for line in lines if "state =" in line), "loaded")
    runs_line = next((line.strip() for line in lines if "runs =" in line), "")
    exit_line = next((line.strip() for line in lines if "last exit code =" in line), "")
    extra = " | ".join(part for part in (state_line, runs_line, exit_line) if part)
    print(f"  • launchctl  : ✅ 활성 ({extra})")
    return 0


def print_launchd_status(
    runtime_context: RuntimeContext | None = None,
    *,
    output_format: str = "text",
) -> int:
    """macOS LaunchAgent 설정·활성 상태·최근 로그 요약을 출력한다."""
    if sys.platform != "darwin":
        if is_pipe_format(output_format):
            emit_launchd_pipe_status(label="", plist_path=None, installed=False, output_format=output_format, platform=sys.platform)
        else:
            print("⚠️ macOS(darwin) 환경에서만 --launchd-status를 지원합니다.", file=sys.stderr)
        return 1

    effective_context = runtime_context or RuntimeContext()
    label = effective_context.launchd_label
    plist_path = effective_context.launch_agents_dir / f"{label}.plist"
    if is_pipe_format(output_format):
        installed = plist_path.is_file()
        emit_launchd_pipe_status(label=label, plist_path=plist_path, installed=installed, output_format=output_format)
        return 0 if installed else 1
    print(f"📋 LaunchAgent 상태 점검 ({label})")
    if not plist_path.is_file():
        print(f"  • plist 파일 : ❌ 미설치 ({plist_path})")
        return 1

    print(f"  • plist 파일 : ✅ 존재 ({plist_path})")
    _print_plist_details(plist_path)
    status_code = _query_and_print_launchctl_state(label)
    _print_launchd_log_tail(effective_context.launchd_logs_dir)
    return status_code


def _search_prompt_dataset(target_dir: Path, keyword: str, keyword_raw: str) -> None:
    """prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl에서 키워드를 PermissionError 안전하게 검색한다 (EC-13)."""
    dataset_file = target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl"
    if not dataset_file.is_file():
        return
    prompt_matches = [
        record_dict
        for record_dict in iter_jsonl_dicts(dataset_file)
        if keyword in normalize_unicode_nfc(str(record_dict.get("prompt_text", ""))).lower()
        or keyword in normalize_unicode_nfc(str(record_dict.get("project", ""))).lower()
    ]
    print(f"\n💬 [프롬프트 본문 검색] '{keyword_raw}' 결과: {len(prompt_matches)}건")
    for matched_prompt in prompt_matches[:20]:
        prompt_body = str(matched_prompt.get("prompt_text", ""))
        preview = prompt_body.replace("\n", " ")[:120]
        suffix = "..." if len(prompt_body) > 120 else ""
        print(f"  • [{matched_prompt.get('timestamp_iso', '-')}] ({matched_prompt.get('tool', '-')} | {matched_prompt.get('project', '-')})")
        print(f"    ↳ 내용: {preview}{suffix}")
        print(f"    ↳ 출처: {matched_prompt.get('source_path', '-')} (session: {matched_prompt.get('session_id', '-')})")
    if len(prompt_matches) > 20:
        print(f"  ... 외 {len(prompt_matches) - 20}건 (전체 내용은 prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md 참조)")


def _search_trajectory_datasets(target_dir: Path, keyword: str, keyword_raw: str) -> None:
    """trajectories/data/*.jsonl에서 L4 실행 궤적 키워드를 PermissionError 안전하게 검색한다."""
    trajectory_data_dir = target_dir / "trajectories" / "data"
    if not trajectory_data_dir.is_dir():
        return
    try:
        jsonl_files = sorted(trajectory_data_dir.glob("*.jsonl"))
    except OSError:
        return
    trajectory_matches = [
        event_dict
        for jsonl_path in jsonl_files
        for event_dict in iter_jsonl_dicts(jsonl_path)
        if event_dict.get("role") != "user"
        and (
            keyword in normalize_unicode_nfc(str(event_dict.get("content", ""))).lower()
            or keyword in normalize_unicode_nfc(str(event_dict.get("tool_name", ""))).lower()
        )
    ]
    print(f"\n⚙️ [세션 응답·생성 프롬프트·실행 기록 검색 (L4)] '{keyword_raw}' 결과: {len(trajectory_matches)}건")
    for matched_trajectory_event in trajectory_matches[:20]:
        body = str(matched_trajectory_event.get("content", ""))
        preview = body.replace("\n", " ")[:120]
        suffix = "..." if len(body) > 120 else ""
        tool_name = matched_trajectory_event.get("tool_name")
        role_tag = f"{matched_trajectory_event.get('role')}:{tool_name}" if tool_name else str(matched_trajectory_event.get("role"))
        print(f"  • [{matched_trajectory_event.get('timestamp_iso')}] ({matched_trajectory_event.get('tool')} | {role_tag} | {matched_trajectory_event.get('project')})")
        print(f"    ↳ 내용: {preview}{suffix}")
        print(f"    ↳ 세션: {matched_trajectory_event.get('session_id')} (step: {matched_trajectory_event.get('step_index')})")
    if len(trajectory_matches) > 20:
        print(f"  ... 외 {len(trajectory_matches) - 20}건 (전체 내용은 trajectories/README.md 참조)")


def _load_manifest_for_search(manifest_file: Path, keyword_raw: str, output_format: str) -> dict[str, object] | None:
    if not manifest_file.is_file():
        if is_pipe_format(output_format):
            emit_find_pipe_error(keyword_raw, f"MANIFEST.json missing: {manifest_file}", output_format)
        else:
            print(f"⚠️ '{manifest_file}' 파일이 없습니다. 먼저 수집을 1회 실행해 주세요.", file=sys.stderr)
        return None
    try:
        data = json.loads(manifest_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("MANIFEST.json root is not an object")
        return data
    except (OSError, json.JSONDecodeError, ValueError, TypeError, RecursionError):
        if is_pipe_format(output_format):
            emit_find_pipe_error(keyword_raw, f"MANIFEST.json unreadable: {manifest_file}", output_format)
        else:
            print(f"⚠️ '{manifest_file}' 파일을 읽거나 파싱할 수 없습니다. 수집을 다시 실행해 주세요.", file=sys.stderr)
        return None


def _item_matches_keyword(item: object, keyword: str) -> bool:
    return isinstance(item, dict) and any(
        keyword in normalize_unicode_nfc(str(item.get(field_name, ""))).lower()
        for field_name in ("flat_filename", "source_path", "project", "category")
    )


def run_keyword_search(target_dir: Path, keyword_raw: str, *, output_format: str = "text") -> int:
    """MANIFEST.json, 프롬프트 데이터셋, L4 궤적에서 키워드를 NFC 대소문자 무시 검색하고 종료 코드를 반환한다."""
    data = _load_manifest_for_search(target_dir / "MANIFEST.json", keyword_raw, output_format)
    if data is None:
        return 1

    keyword = normalize_unicode_nfc(keyword_raw).lower()
    raw_items = data.get("items", [])
    matches = [item for item in (raw_items if isinstance(raw_items, list) else []) if _item_matches_keyword(item, keyword)]
    if is_pipe_format(output_format):
        emit_find_pipe_result(keyword_raw, matches, output_format)
        return 0

    print(f"🔎 [파일/경로 검색] '{keyword_raw}' 결과: {len(matches)}건")
    for matched_item in matches:
        print(f"  • [{matched_item.get('category', '-')}/{matched_item.get('subcategory', '-')}] {matched_item.get('flat_filename', '-')}")
        print(f"    ↳ 프로젝트 : {matched_item.get('project', '-')}")
        print(f"    ↳ 원본 경로: {matched_item.get('source_path', '-')}")

    _search_prompt_dataset(target_dir, keyword, keyword_raw)
    _search_trajectory_datasets(target_dir, keyword, keyword_raw)
    return 0


def run_self_tests(verbose: bool = False) -> None:
    """저장소 루트의 test_central_docs_collector.py 단위/통합 테스트 스위트를 실행한다."""
    if not UNITTEST_PATH.is_file():
        if verbose:
            print(f"❌ 테스트 파일이 존재하지 않습니다: {UNITTEST_PATH}", file=sys.stderr)
            raise SystemExit(1)
        return

    command = [sys.executable, "-m", "unittest"]
    if verbose:
        command.append("-v")
    command.append(UNITTEST_PATH.name)

    if verbose:
        result = subprocess.run(command, cwd=UNITTEST_PATH.parent, check=False)
        raise SystemExit(result.returncode)

    result = subprocess.run(command, cwd=UNITTEST_PATH.parent, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        print("❌ 사전 검증 테스트(test_central_docs_collector.py) 실패! 수집을 중단합니다:\n", file=sys.stderr)
        print(result.stderr or result.stdout, file=sys.stderr)
        raise SystemExit(result.returncode)
    print("✅ 사전 검증 테스트(test_central_docs_collector.py) 통과", file=sys.stderr)


# ======== 노트 ========
# 1 AppleScript argv 인자 분리
#   설명: 기존 f'display notification "{safe_msg}"' 문자열 보간은 백슬래시·개행 포함 시 구문이 깨지거나
#     스크립트 인젝션 위험이 있었다(EC-11). osascript on run argv -- msg title 패턴으로 완전 차단했다.
#   관련: CWE-78, 실용주의 프로그래머, NIST SP 800-218
#   개념: 인젝션 방어, argv 분리 전달
# 2 원자적 launchd plist 기록 및 라벨 주입
#   설명: plistlib.dumps + write_bytes_atomic으로 원자 교체를 보장하고, RuntimeContext.launchd_label을
#     모든 launchd 작업에 일관 적용해 파사드 LAUNCHD_LABEL 패치 브리지를 보존한다.
#   관련: POSIX.1-2024 rename(2) atomicity, 리팩터링 2판 (Seam)
#   개념: 원자적 교체, Seam 보존
