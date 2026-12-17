# ---
# title: collector/cli.py
# description: POSIX/clig.dev 준수 CLI 파서(--version·prog·상호배타·--no-tasks) 및 SIGPIPE/SIGTERM 안전 진입점 (L4 CLI)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 cli.py는 DEFAULT_TARGET_DIR를 collector.paths에서 직접 읽어 파사드 브리지 패치를 무시했고,
#   total_imports=16(한도 15 초과) 및 _dispatch_cli_args(CC=16)·run_cli(CC=13) 복잡도를 초과했다.
#   RuntimeContext.default_target_dir 바인딩, 임포트 축소(<=14), 헬퍼 분해(CC<=9)로 개선한다.
#   참고 도서: Code Complete 2 Ch.8·17 (방어적 입력 검증·명시적 제어흐름),
#   리팩터링 2판 (Extract Function·Facade/Seam 보존), Efficient Linux at the Command Line (SIGPIPE).
#   참고 표준: POSIX.1-2024 XBD Ch.12.2 Guideline 10 ('--' 구분자) & SIGPIPE, clig.dev, GNU Coding Standards,
#   Python signal Docs Note on SIGPIPE (https://docs.python.org/3/library/signal.html#note-on-sigpipe).
# [동작] prog="central-docs", --version, POSIX '--' 종료 구분자, 상호배타 launchd 그룹, --launchd-interval 범위 검증을
#   구성하고 SystemExit 포함 SIGPIPE 무트레이스백 종료 및 깔끔한 stderr 오류 코드(2=사용법, 1=런타임/I/O)를 보장한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py (DEFAULT_TARGET_DIR 패치·POSIX '--'·오류 계약),
#   test_resilience_quality.py (FI-3 SIGPIPE·FI-4 SIGTERM·EC-27)로 검증한다.
# [한계] 실제 수집 로직은 주입된 hooks 또는 CollectCommand에 위임하며 본 모듈은 CLI 계약 경계만 담당한다.
from __future__ import annotations

import argparse
import contextlib
import os
import signal
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from collector.config import CATEGORY_META
from collector.models import CollectedItem, CollectOptions
from collector.ops import (
    install_launchd_agent,
    print_launchd_status,
    run_keyword_search,
    run_self_tests,
    send_macos_notification,
    uninstall_launchd_agent,
)
from collector.paths import COLLECTOR_VERSION
from collector.pipe_render import format_collection_pipe_output, is_pipe_format
from collector.pipeline import CollectCommand
from collector.runtime import RuntimeContext


@dataclass
class CliActionHooks:
    """파사드 계층의 테스트 모킹 훅을 CLI 실행기에 주입하기 위한 어댑터 객체."""

    run_self_tests: Callable[[bool], None]
    install_launchd_agent: Callable[..., Path]
    uninstall_launchd_agent: Callable[[], bool]
    print_launchd_status: Callable[[], int]
    run_keyword_search: Callable[[Path, str], int | None]
    collect_all: Callable[..., tuple[list[CollectedItem], int, Path, Path]]


def _default_cli_hooks(runtime_context: RuntimeContext) -> CliActionHooks:
    """실제 collector 서비스 구현체로 구성된 기본 CLI 훅을 생성한다."""

    def _run_collect(
        workspace_root: Path,
        target_dir: Path,
        **kwargs: object,
    ) -> tuple[list[CollectedItem], int, Path, Path]:
        options = CollectOptions.from_kwargs(kwargs)
        return CollectCommand(workspace_root, target_dir, options=options, runtime_context=runtime_context).execute()

    return CliActionHooks(
        run_self_tests=run_self_tests,
        install_launchd_agent=lambda interval_seconds=10800, git_push=False, notify=False: install_launchd_agent(
            interval_seconds=interval_seconds, git_push=git_push, notify=notify, runtime_context=runtime_context
        ),
        uninstall_launchd_agent=lambda: uninstall_launchd_agent(runtime_context=runtime_context),
        print_launchd_status=lambda output_format="text": print_launchd_status(
            runtime_context=runtime_context, output_format=output_format
        ),
        run_keyword_search=run_keyword_search,
        collect_all=_run_collect,
    )


_VALUE_OPTIONS: frozenset[str] = frozenset({
    "-w", "--workspace", "-t", "--target", "-f", "--find", "--launchd-interval", "--format",
})


def _strip_trailing_end_of_options(raw_args: Sequence[str]) -> list[str]:
    """POSIX.1-2024 Guideline 10: 옵션 인자가 아닌 말미 단독 '--' 종료 구분자를 수락한다."""
    args_list = list(raw_args)
    index = 0
    arg_count = len(args_list)
    while index < arg_count:
        token = args_list[index]
        if token in _VALUE_OPTIONS:
            index += 2
            continue
        if token == "--":
            return args_list[:index] if index == arg_count - 1 else args_list
        index += 1
    return args_list


class _PosixArgumentParser(argparse.ArgumentParser):
    """피연산자 없는 단독 '--' 옵션 종료 구분자(POSIX.1-2024 Guideline 10)를 수락하는 파서."""

    def parse_args(  # type: ignore[override]
        self,
        args: Sequence[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> argparse.Namespace:
        """말미 단독 '--' 옵션 종료 구분자를 전처리한 뒤 표준 ArgumentParser로 인자를 파싱한다."""
        effective_args = sys.argv[1:] if args is None else args
        return super().parse_args(_strip_trailing_end_of_options(effective_args), namespace)


def _parse_launchd_interval(raw_value: str) -> int:
    """--launchd-interval 인자가 60 이상의 정수인지 CLI 사용법 검증 단계(exit 2)에서 확인한다."""
    try:
        seconds = int(raw_value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"유효한 정수(초)가 아닙니다: {raw_value!r}") from None
    if seconds < 60:
        raise argparse.ArgumentTypeError(
            f"launchd 실행 주기(--launchd-interval)는 최소 60초 이상이어야 합니다: {seconds}"
        )
    return seconds


def _add_launchd_arguments(parser: argparse.ArgumentParser) -> None:
    """macOS launchd 주기 실행 관리 옵션을 상호배타 그룹으로 파서에 등록한다."""
    parser.add_argument(
        "--launchd-interval", type=_parse_launchd_interval, default=10800,
        help="--install-launchd 실행 주기(초, 기본값: 10800 = 3시간, 최소 60초)",
    )
    launchd_group = parser.add_mutually_exclusive_group()
    launchd_group.add_argument(
        "--install-launchd", action="store_true",
        help="macOS launchd 백그라운드 자동 수집 에이전트 설치/갱신 (기본 3시간 주기)",
    )
    launchd_group.add_argument(
        "--uninstall-launchd", action="store_true",
        help="macOS launchd 백그라운드 자동 수집 에이전트 해제 및 plist 파일 제거",
    )
    launchd_group.add_argument(
        "--launchd-status", action="store_true",
        help="macOS launchd 백그라운드 에이전트 등록 상태 및 최근 로그 확인",
    )


def build_arg_parser(runtime_context: RuntimeContext | None = None) -> argparse.ArgumentParser:  # ---- 1
    """POSIX/clig.dev/GNU 표준(--version, prog, 단독 '--', 상호배타 launchd, --no-tasks) CLI 파서를 구성한다 (EC-27)."""
    effective_context = runtime_context or RuntimeContext()
    default_workspace_dir = effective_context.default_workspace_dir
    default_target = effective_context.default_target_dir
    parser = _PosixArgumentParser(
        prog="central-docs",
        description=(
            "central-docs — 설계·결정·프롬프트 자산 다계층 민감정보 정화 중앙 수집·검색기\n\n"
            "Examples:\n"
            "  central-docs --launchd-status --json\n"
            "  central-docs -f decision --format ndjson | jq -r '.path'"
        ),
        epilog="Exit Codes: 0 정상 | 1 테스트·검색·실행 실패 | 2 인자 오류 | 130 SIGINT\nEnvironment: NO_COLOR",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {COLLECTOR_VERSION}")
    parser.add_argument("-w", "--workspace", type=Path, default=default_workspace_dir, help=f"스캔할 워크스페이스 루트 경로 (기본값: {default_workspace_dir})")
    parser.add_argument("-t", "--target", type=Path, default=None, help=f"수집된 파일을 저장할 중앙 폴더 (기본값: {default_target})")
    parser.add_argument("-f", "--find", type=str, default=None, help="수집된 파일명·원본 경로 또는 과거 프롬프트 내용에서 키워드를 즉시 검색")
    parser.add_argument("--test", action="store_true", help="단위/통합 테스트(test_central_docs_collector.py)만 단독 실행")
    parser.add_argument("--skip-test", action="store_true", help="수집 전 자동 사전 검증 테스트 생략")
    parser.add_argument("--no-global", action="store_true", help="글로벌 경로(~/.claude, ~/.gemini/antigravity*) 스캔 및 프롬프트 추출 제외")
    parser.add_argument("--include-tasks", dest="include_tasks", action="store_true", default=True, help="backlog/decisions 외에 backlog/tasks 카드들도 함께 수집 (기본값: True)")
    parser.add_argument("--no-tasks", dest="include_tasks", action="store_false", help="backlog/tasks 및 completed 태스크 카드를 수집에서 제외")
    parser.add_argument("--clean-all", action="store_true", help="중앙 폴더의 모든 기존 파일을 비우고 처음부터 새로 수집")
    parser.add_argument("--git-snapshot", action="store_true", help="수집 완료 후 중앙 폴더(~/central-docs)에 로컬 Git 스냅샷 자동 커밋 (변경 시에만)")
    parser.add_argument("--git-push", action="store_true", help="--git-snapshot 커밋 후 origin 원격 저장소가 설정되어 있으면 자동 push (Private 원격 권장)")
    parser.add_argument("--notify", action="store_true", help="사전 테스트 실패·누락 경고·단조감소 발생 시 macOS 알림 전송")
    parser.add_argument("--no-sanitize", action="store_true", help="공개용 다계층 민감정보·법적위험 정화 필터를 비활성화하고 원본 그대로 수집")
    parser.add_argument("--format", choices=("text", "json", "ndjson"), default="text", help="출력 형식 (text | json | ndjson, 기본값: text)")
    parser.add_argument("--json", dest="json_output", action="store_true", help="RFC 8259 JSON 파이프 봉투 출력(--format json 단축)")
    _add_launchd_arguments(parser)
    return parser


def _print_collection_summary(
    items: list[CollectedItem],
    prompt_count: int,
    target_dir: Path,
    index_path: Path,
    manifest_path: Path,
    include_global: bool,
) -> None:
    """수집 완료 후 관점별 통계와 주요 산출물 경로를 표준 출력으로 요약한다."""
    print("📊 [관점별 수집 현황]")
    for category_key, (category_title, _) in CATEGORY_META.items():
        category_items = [item for item in items if item.category == category_key]
        md_count = sum(1 for item in category_items if item.extension == ".md")
        non_md_count = len(category_items) - md_count
        print(
            f"  - {category_title:<36}: 총 {len(category_items):>3}개 "
            f"(MD {md_count:>3}개 / 비-MD {non_md_count:>3}개)"
        )

    if include_global:
        prompt_lines = (
            "\n💬 [프롬프트 전수 추출 결과]",
            f"  - Claude · Antigravity · Codex · Cursor 통합 고유 프롬프트: 총 {prompt_count:,}건 추출 완료",
            f"  - 전체 시계열 마크다운: {target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md'}",
            f"  - Claude 프로젝트별  : {target_dir / 'prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md'}",
            f"  - Antigravity 세션별 : {target_dir / 'prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md'}",
            f"  - Codex · Cursor 모음: {target_dir / 'prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md'}",
            f"  - 통합 JSONL 데이터셋 : {target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl'}",
            f"  - 공개 쇼케이스 대문  : {target_dir / 'prompts' / 'README.md'}",
            f"  - L4 세션 실행 궤적   : {target_dir / 'trajectories' / 'README.md'}",
        )
        print("\n".join(prompt_lines))

    summary_lines = (
        f"\n✨ 완료! 총 {len(items)}개의 파일이 '{target_dir}' (평탄 + by-repo/ 저장소별 폴더)에 수집되었습니다.",
        f"   📑 통합 목차 및 출처 인덱스 : {index_path}",
        f"   🏛️ 프롬프트 계층 디렉터리   : {target_dir / 'prompt-hierarchy'}",
        f"   📚 레퍼런스(Chip Huyen·논문): {target_dir / 'references'}",
        f"   📑 프롬프트 계층 요약 인덱스: {target_dir / 'PROMPT_HIERARCHY.md'}",
        f"   🧭 저장소별 결정사항 인덱스 : {target_dir / 'DECISIONS_INDEX.md'}",
        f"   🛡️ 완전성 · 누락 감사 보고서: {target_dir / 'COVERAGE_AUDIT.md'}",
        f"   📂 저장소별 L0~L4 디렉터리  : {target_dir / 'by-repo'}",
        f"   🧾 원본 경로 매핑 매니페스트: {manifest_path}",
    )
    print("\n".join(summary_lines))


def _resolve_output_format(args: argparse.Namespace) -> str:
    return "json" if getattr(args, "json_output", False) else str(getattr(args, "format", "text"))


def _invoke_launchd_status(hooks: CliActionHooks, output_format: str) -> int:
    if is_pipe_format(output_format):
        try:
            return hooks.print_launchd_status(output_format=output_format)  # type: ignore[call-arg]
        except TypeError:
            pass
    return hooks.print_launchd_status()


def _handle_early_cli_modes(args: argparse.Namespace, hooks: CliActionHooks, output_format: str) -> bool:
    """--test 및 launchd 관리 단발 모드를 실행하고 수집으로 폴스루하지 않도록 종료 여부를 반환한다."""
    if args.test:
        hooks.run_self_tests(True)
        return True
    if args.install_launchd:
        hooks.install_launchd_agent(interval_seconds=args.launchd_interval, git_push=args.git_push, notify=args.notify)
        return True
    if args.uninstall_launchd:
        hooks.uninstall_launchd_agent()
        return True
    if args.launchd_status:
        raise SystemExit(_invoke_launchd_status(hooks, output_format))
    return False


def _is_existing_non_directory(path: Path) -> bool:
    """경로가 이미 존재하는 일반 파일 또는 비-디렉터리 심볼릭 링크인지 안전하게 판별한다."""
    try:
        return (path.exists() or path.is_symlink()) and not path.is_dir()
    except OSError:
        return False


def _resolve_workspace_and_target(
    args: argparse.Namespace,
    runtime_context: RuntimeContext,
) -> tuple[Path, Path]:
    """CLI 인자에서 워크스페이스와 타겟 디렉터리 경로를 결정하고 비-디렉터리 타겟을 거부한다."""
    workspace_root = args.workspace.expanduser().resolve()
    if args.target is not None:
        target_dir = args.target.expanduser().resolve()
    elif workspace_root == runtime_context.default_workspace_dir.expanduser().resolve():
        target_dir = runtime_context.default_target_dir.expanduser().resolve()
    else:
        target_dir = (workspace_root.parent / "central-docs").resolve()

    if _is_existing_non_directory(target_dir):
        print(f"오류: 타겟 경로가 디렉터리가 아닙니다: {target_dir}", file=sys.stderr)
        raise SystemExit(2)
    return workspace_root, target_dir


def _run_pre_collect_tests(args: argparse.Namespace, hooks: CliActionHooks) -> None:
    """--skip-test가 아니면 사전 단위 테스트를 실행하고 실패 시 선택적 알림 후 중단한다."""
    if args.skip_test:
        return
    try:
        hooks.run_self_tests(False)
    except SystemExit as exc:
        if args.notify and exc.code not in (0, None):
            send_macos_notification("central-docs 테스트 실패", "사전 검증 테스트가 실패하여 수집을 중단했습니다.")
        raise


def _run_find_mode(args: argparse.Namespace, hooks: CliActionHooks, target_dir: Path, output_format: str) -> None:
    if is_pipe_format(output_format) and hooks.run_keyword_search is run_keyword_search:
        search_exit_code = run_keyword_search(target_dir, args.find, output_format=output_format)
    else:
        search_exit_code = hooks.run_keyword_search(target_dir, args.find)
    if isinstance(search_exit_code, int) and search_exit_code != 0:
        raise SystemExit(search_exit_code)


def _dispatch_cli_args(
    args: argparse.Namespace,
    runtime_context: RuntimeContext,
    hooks: CliActionHooks,
) -> None:
    """파싱된 CLI 인자를 테스트/launchd/검색/수집 모드로 라우팅한다."""
    output_format = _resolve_output_format(args)
    if _handle_early_cli_modes(args, hooks, output_format):
        return
    if args.find is not None and not args.find.strip():
        print("오류: -f/--find 검색어는 비어 있을 수 없습니다.", file=sys.stderr)
        raise SystemExit(2)

    workspace_root, target_dir = _resolve_workspace_and_target(args, runtime_context)
    if args.find is not None:
        _run_find_mode(args, hooks, target_dir, output_format)
        return

    if not workspace_root.is_dir():
        print(f"오류: 워크스페이스 디렉터리가 존재하지 않습니다: {workspace_root}", file=sys.stderr)
        raise SystemExit(2)

    _run_pre_collect_tests(args, hooks)
    log_stream = sys.stderr if is_pipe_format(output_format) else sys.stdout
    print(f"🔍 스캔 시작 워크스페이스: {workspace_root}", file=log_stream)
    if not args.no_global:
        print(
            f"🌐 글로벌 AI 경로 포함  : {runtime_context.claude_home}, {runtime_context.gemini_home}, "
            f"{runtime_context.codex_home}, {runtime_context.cursor_home}",
            file=log_stream,
        )
    print(f"📂 중앙 저장소 대상 경로: {target_dir}\n", file=log_stream)

    items, prompt_count, index_path, manifest_path = hooks.collect_all(
        workspace_root=workspace_root, target_dir=target_dir, include_global=not args.no_global,
        include_tasks=args.include_tasks, clean_all=args.clean_all,
        git_snapshot=args.git_snapshot or args.git_push, git_push=args.git_push,
        notify=args.notify, sanitize=not args.no_sanitize,
    )
    if is_pipe_format(output_format):
        format_collection_pipe_output(items, prompt_count, target_dir, index_path, manifest_path, output_format)
        return
    _print_collection_summary(items, prompt_count, target_dir, index_path, manifest_path, not args.no_global)


def _silence_broken_pipe_stdout() -> None:  # ---- 2
    """Python signal 문서 권고 패턴에 따라 깨진 stdout 파이프를 /dev/null로 리다이렉트해 종료 시 오류를 막는다 (EC-16)."""
    try:
        devnull_file_descriptor = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_file_descriptor, sys.stdout.fileno())
        finally:
            os.close(devnull_file_descriptor)
    except (OSError, ValueError):
        pass


def _flush_stdout_safely() -> bool:
    """stdout 버퍼를 안전하게 플러시하고 깨진 파이프(SIGPIPE)면 fd 1을 침묵 처리 후 True를 반환한다."""
    try:
        sys.stdout.flush()
        return False
    except BrokenPipeError:
        _silence_broken_pipe_stdout()
        return True


def _handle_sigterm(_signum: int, _frame: object) -> None:
    """SIGTERM 수신 시 SystemExit(143)을 발생시켜 원자 쓰기 cleanup(finally/except BaseException)이 실행되게 한다."""
    raise SystemExit(143)


@contextlib.contextmanager
def _sigterm_guard(enabled: bool) -> Iterator[None]:
    """요청된 경우에만 SIGTERM 핸들러를 등록하고 종료 시 원래 핸들러로 복구한다."""
    previous_sigterm = None
    if enabled and hasattr(signal, "SIGTERM"):
        with contextlib.suppress(OSError, ValueError):
            previous_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        yield
    finally:
        if previous_sigterm is not None:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(signal.SIGTERM, previous_sigterm)


def run_cli(
    argv: list[str] | None = None,
    runtime_context: RuntimeContext | None = None,
    hooks: CliActionHooks | None = None,
    install_signal_handlers: bool = False,
) -> None:
    """SIGPIPE/SIGTERM/I/O/런타임 오류를 안전 처리하는 최상위 CLI 실행 진입점."""
    effective_context = runtime_context or RuntimeContext()
    effective_hooks = hooks or _default_cli_hooks(effective_context)

    with _sigterm_guard(install_signal_handlers):
        try:
            args = build_arg_parser(effective_context).parse_args(argv)
            _dispatch_cli_args(args, effective_context, effective_hooks)
            if _flush_stdout_safely():
                raise SystemExit(141)
        except BrokenPipeError:
            _silence_broken_pipe_stdout()
            raise SystemExit(141) from None
        except SystemExit as exit_error:
            if _flush_stdout_safely() and exit_error.code in (0, 1, None):
                raise SystemExit(141) from None
            raise
        except KeyboardInterrupt:
            raise SystemExit(130) from None
        except (OSError, RuntimeError, TimeoutError, ValueError) as runtime_error:
            print(f"오류: {runtime_error}", file=sys.stderr)
            raise SystemExit(1) from None


# ======== 노트 ========
# 1 POSIX / clig.dev / GNU CLI 계약 및 DEFAULT_TARGET_DIR 브리지
#   설명: prog="central-docs", --version, --include-tasks/--no-tasks 공유 dest,
#     RuntimeContext.default_target_dir 참조로 파사드 패치 브리지와 EC-27 계약을 충족한다.
#   관련: POSIX.1-2024 Ch.12, https://clig.dev/, GNU Coding Standards
#   개념: POSIX CLI 계약, 의존성 주입
# 2 Python 공식 SIGPIPE 안전 종료 패턴
#   설명: 조기 파이프 닫힘(| head -n 1) 시 BrokenPipeError 및 TextIOWrapper 종료 stderr 오염을 0바이트로 차단한다(EC-16).
#   관련: https://docs.python.org/3/library/signal.html#note-on-sigpipe
#   개념: SIGPIPE, 파이프라인 안전 종료
