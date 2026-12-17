# ---
# title: test_resilience_quality.py
# description: 장애·시그널 주입(FI-1~4), 동시성·TOCTOU 레이스(CC-1~4), Phase 1A 적대적 엣지케이스(EC-01~28) 검증 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] ENOSPC·EXDEV·읽기전용·타임아웃·손상 SQLite·SIGPIPE·SIGTERM 장애 복구, 4프로세스 배타락·심링크 스왑 TOCTOU·
#   WAL 동시 읽기·원자 하드링크 레이스, 그리고 Phase 1A 적대적 엣지케이스(EC-01~28)를 독립 모듈로 분리해
#   FF-06(Ce<=12·imports<=15) 및 SRP를 준수하면서 신뢰성·보안 회귀를 영구 차단한다.
#   참고 도서: 데이터 중심 어플리케이션 설계 Ch.7 (격리·배타락·원자성), Code Complete 2 Ch.8 (방어적 경계),
#   클린 소프트웨어 Ch.8 (SRP), 리팩터링 2판 (Extract Module).
#   참고 표준: POSIX.1-2024 (flock·O_NOFOLLOW·SIGPIPE·SIGTERM·rename), ISO/IEC 25010:2023 (Reliability·Security).
# [동작] macOS spawn 멀티프로세싱, 스레드 TOCTOU 공격 루프, 서브프로세스 시그널 주입으로 실전 장애·레이스 조건을 재현한다.
# [확인] python3 -B -m unittest -v test_resilience_quality.py, /usr/bin/python3 -B -m unittest test_resilience_quality.py,
#   arch-fitness.py --strict, ruff check, source-header lint --strict로 검증한다.
# [한계] chmod 000 읽기 거부 검증은 non-root 실행 환경에서만 활성화된다.
from __future__ import annotations

import errno
import hashlib
import json
import multiprocessing
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import adapters, cli, domain, git_extractor, models, pipeline, syncer

ENTRYPOINT_PATH = REPO_ROOT / "central-docs-collector.py"


def _create_sample_workspace(workspace_root: Path) -> None:
    (workspace_root / "alpha-app").mkdir(parents=True, exist_ok=True)
    (workspace_root / "alpha-app" / "CLAUDE.md").write_text("# Alpha Rules\nAlways test.\n", encoding="utf-8")
    (workspace_root / "alpha-app" / "AGENTS.md").write_text("# Alpha Agents\nUse DAG.\n", encoding="utf-8")
    dec_dir = workspace_root / "alpha-app" / "decisions"
    dec_dir.mkdir(parents=True, exist_ok=True)
    (dec_dir / "decision-1-아키텍처.md").write_text("# Decision 1\nClean layers.\n", encoding="utf-8")
    (workspace_root / "beta-lib" / "docs").mkdir(parents=True, exist_ok=True)
    (workspace_root / "beta-lib" / "docs" / "architecture.rst").write_text("Architecture\n============\n", encoding="utf-8")
    (workspace_root / "beta-lib" / "SECURITY.md").write_text("# Security\nNo secrets.\n", encoding="utf-8")
    (workspace_root / "beta-lib" / ".env").write_text("SECRET_KEY=SHOULD_NEVER_COLLECT\n", encoding="utf-8")


def _mp_collect_worker(workspace_str: str, target_str: str, barrier: object, result_queue: object) -> None:  # ---- 1
    """CC-1 다중 프로세스 동시 수집 워커 (macOS spawn 호환 최상위 함수)."""
    try:
        barrier.wait(timeout=15)  # type: ignore[attr-defined]
        options = models.CollectOptions(include_global=False, include_tasks=True, clean_all=False, sanitize=True, git_snapshot=True)
        items, _, _, manifest_path = pipeline.CollectCommand(Path(workspace_str), Path(target_str), options=options).execute()
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        result_queue.put(("ok", len(items), manifest_data.get("total_count")))  # type: ignore[attr-defined]
    except BaseException as exc:  # noqa: BLE001
        result_queue.put(("err", f"{type(exc).__name__}: {exc}", 0))  # type: ignore[attr-defined]


class TestFaultInjectionSignalsAndEdgeCases(unittest.TestCase):
    """FI-1~4 장애·시그널 주입 및 Phase 1A 적대적 엣지케이스 EC-01~EC-28 전수 회귀."""

    def test_fi1_enospc_and_readonly_target_atomic_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            opts = models.CollectOptions(include_global=False, sanitize=True)
            pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
            before_manifest = (target / "MANIFEST.json").read_text(encoding="utf-8")

            enospc = OSError(errno.ENOSPC, "No space left")
            with mock.patch("os.replace", side_effect=enospc), self.assertRaises(OSError):
                adapters.filesystem.write_bytes_atomic(target / "MANIFEST.json", b'{"new": 1}')
            self.assertEqual((target / "MANIFEST.json").read_text(encoding="utf-8"), before_manifest)
            self.assertEqual(list(target.glob(".cdc_tmp_*")), [])

            ro_target = root / "ro_target"
            ro_target.mkdir()
            ro_target.chmod(0o555)
            try:
                completed = subprocess.run(
                    [sys.executable, "-B", str(ENTRYPOINT_PATH), "--skip-test", "--no-global", "-w", str(workspace_dir), "-t", str(ro_target)],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(completed.returncode, 0)
            finally:
                ro_target.chmod(0o755)

    def test_fi2_exdev_unreadable_dir_git_timeout_and_corrupt_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            src, dst = root / "src.txt", root / "dst.txt"
            src.write_text("exdev-payload", encoding="utf-8")
            with mock.patch("os.link", side_effect=OSError(errno.EXDEV, "Cross-device link")):
                adapters.filesystem.atomic_hardlink_or_copy(src, dst)
            self.assertEqual(dst.read_text(encoding="utf-8"), "exdev-payload")

            workspace_dir = root / "ws_perm"
            locked_dir = workspace_dir / "proj" / "secret-locked"
            locked_dir.mkdir(parents=True)
            (locked_dir / "CLAUDE.md").write_text("# Locked\n", encoding="utf-8")
            locked_dir.chmod(0o000)
            warnings: list[str] = []
            try:
                adapters.scanners.scan_workspace(workspace_dir, walk_warnings=warnings)
            finally:
                locked_dir.chmod(0o755)
            if os.geteuid() != 0:
                self.assertTrue(any("권한" in msg or "오류" in msg for msg in warnings))

            git_workspace = root / "git_ws"
            (git_workspace / "repo-a" / ".git").mkdir(parents=True)
            git_warnings: list[str] = []
            with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["git"], 1)):
                commits = adapters.extractors.extract_git_commit_logs(git_workspace, warnings=git_warnings)
            self.assertEqual(commits, {})
            self.assertTrue(any("타임아웃" in msg for msg in git_warnings))

            nested_commit_old = models.GitCommitRecord("aaa1111", "2026-10-01 09:00", "dev", "G", "", "old", "", "/ws/a")
            nested_commit_new = models.GitCommitRecord("bbb2222", "2026-10-02 10:00", "dev", "G", "", "new", "", "/ws/a/sub")
            merged_commits = git_extractor._merge_bucket_commits(
                [nested_commit_old], [nested_commit_old, nested_commit_new]
            )
            self.assertEqual([entry.hash for entry in merged_commits], ["bbb2222", "aaa1111"])

            corrupt_db = root / "corrupt.db"
            corrupt_db.write_bytes(b"NOT A SQLITE DATABASE" * 20)
            self.assertEqual(adapters.io_adapters.read_sqlite_readonly(corrupt_db, "SELECT 1"), [])

    def test_fi3_sigpipe_clean_exit_zero_stderr(self) -> None:
        for flag in ("--help", "--version"):
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            try:
                child_process = subprocess.Popen(
                    [sys.executable, "-B", str(ENTRYPOINT_PATH), flag],
                    stdout=write_fd, stderr=subprocess.PIPE,
                )
            finally:
                os.close(write_fd)
            assert child_process.stderr is not None
            stderr_bytes = child_process.stderr.read()
            child_process.stderr.close()
            return_code = child_process.wait(timeout=10)
            self.assertIn(return_code, (141, -signal.SIGPIPE), f"{flag}: rc={return_code}, stderr={stderr_bytes!r}")
            self.assertEqual(stderr_bytes, b"", f"{flag} leaked stderr on closed stdout pipe")

    def test_fi4_sigterm_handler_and_atomic_reconvergence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            opts = models.CollectOptions(include_global=False, sanitize=True)
            pipeline.CollectCommand(workspace_dir, target, options=opts).execute()

            ready_marker = root / "sigterm_ready.txt"
            probe_code = (
                f"import sys, time; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT)!r}); "
                "from collector import cli; "
                f"ready = Path({str(ready_marker)!r}); "
                "hooks = cli.CliActionHooks("
                "run_self_tests=lambda v: None, install_launchd_agent=lambda **kw: Path('.'), "
                "uninstall_launchd_agent=lambda: False, print_launchd_status=lambda: 0, "
                "run_keyword_search=lambda t, k: 0, "
                "collect_all=lambda **kw: (ready.write_text('READY'), time.sleep(10), ([], 0, Path('.'), Path('.')))[2]); "
                f"cli.run_cli(['--skip-test', '--no-global', '-w', {str(workspace_dir)!r}, '-t', {str(target)!r}], "
                "hooks=hooks, install_signal_handlers=True)"
            )
            child_process = subprocess.Popen(
                [sys.executable, "-B", "-c", probe_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + 10.0
            while not ready_marker.is_file() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready_marker.is_file(), "SIGTERM probe did not reach ready state")
            child_process.send_signal(signal.SIGTERM)
            _, stderr_bytes = child_process.communicate(timeout=15)
            self.assertEqual(child_process.returncode, 143, f"expected 143 on SIGTERM, stderr={stderr_bytes!r}")

            parsed_mid = json.loads((target / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertGreater(parsed_mid["total_count"], 0)
            pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
            self.assertEqual(list(target.rglob(".cdc_tmp_*")), [])

    def _assert_ec01_non_utf8_and_bom_redaction(self, root: Path) -> None:
        secret = "sk-ant-api03-NONUTF8LEAKEDKEY1234567890"
        for name, raw, expected_sub in (
            ("utf16.md", f"# Title\nkey={secret}\n".encode("utf-16"), "# Title\nkey=[REDACTED_API_KEY]"),
            ("utf32.md", f"# Title\nkey={secret}\n".encode("utf-32"), "# Title\nkey=[REDACTED_API_KEY]"),
            ("cp949.md", f"한글비밀={secret}\n".encode("cp949"), "한글비밀=[REDACTED_API_KEY]"),
        ):
            src, dst = root / name, root / f"out_{name}"
            src.write_bytes(raw)
            adapters.filesystem.sanitize_collected_file(src, dst, custom_rules=[], stats={})
            out_bytes = dst.read_bytes()
            self.assertFalse(out_bytes.startswith(b"\xef\xbb\xbf"), f"stray UTF-8 BOM in {name}")
            decoded_out = out_bytes.decode("utf-8")
            self.assertIn(expected_sub, decoded_out, f"decoded text mismatch in {name}")
            self.assertNotIn(secret, decoded_out, f"EC-01 leak in {name}")

        broken_src, broken_dst = root / "broken.md", root / "out_broken.md"
        broken_src.write_bytes(b"\x80\x81key=" + secret.encode("ascii") + b"\xff")
        broken_stats: dict[str, int] = {}
        adapters.filesystem.sanitize_collected_file(broken_src, broken_dst, custom_rules=[], stats=broken_stats)
        broken_out = broken_dst.read_bytes()
        self.assertIn(b"[REDACTED_API_KEY]", broken_out)
        self.assertNotIn(secret.encode("ascii"), broken_out)
        self.assertEqual(broken_stats.get("NON_UTF8_REDACTED"), 1)

        for enc_label in ("utf-16", "utf-32", "utf-8-sig"):
            json_src, json_dst = root / f"bom_{enc_label}.json", root / f"out_{enc_label}.json"
            json_src.write_bytes(json.dumps({"/Users/alice/k": "val1", "~/k": "val2"}).encode(enc_label))
            adapters.filesystem.sanitize_collected_file(
                json_src, json_dst, custom_rules=[], stats={}, home_dir=Path("/Users/alice")
            )
            json_out = json_dst.read_bytes()
            self.assertFalse(json_out.startswith(b"\xef\xbb\xbf"), f"RFC 8259 BOM leak in {enc_label}")
            self.assertEqual(json.loads(json_out.decode("utf-8")), {"~/k": "val1", "~/k_1": "val2"})

    def _assert_ec10_references_redaction(self, root: Path) -> None:
        references_workspace = root / "ref_ws"
        catalog_src = references_workspace / "freeride" / "doctree" / "docs" / "VERIFIED_LIBRARY_CATALOG.md"
        catalog_src.parent.mkdir(parents=True)
        payload = "# Catalog\nsecret=CUSTOM_SECRET_XYZ phone=010-9999-8888\n"
        catalog_src.write_text(payload, encoding="utf-8")
        tg_red, tg_raw, tg_def = root / "tg_red", root / "tg_raw", root / "tg_def"
        for target_root in (tg_red, tg_raw, tg_def):
            note_file = target_root / "references" / "papers" / "notes" / "01-note.md"
            note_file.parent.mkdir(parents=True, exist_ok=True)
            note_file.write_text(payload, encoding="utf-8")

        red_stats: dict[str, int] = {}
        adapters.writers.write_references_directory(
            tg_red, workspace_root=references_workspace,
            redaction_context=models.RedactionContext(
                enabled=True, custom_rules=[models.RedactionRule("CUSTOM_TERM", "CUSTOM_SECRET_XYZ", "<MASKED>")],
                stats=red_stats,
            ),
        )
        adapters.writers.write_references_directory(
            tg_raw, workspace_root=references_workspace, redaction_context=models.RedactionContext(enabled=False)
        )
        adapters.writers.write_references_directory(tg_def, workspace_root=references_workspace)
        for rel in ("verified-library-catalog.md", "papers/notes/01-note.md"):
            red_text = (tg_red / "references" / rel).read_text(encoding="utf-8")
            raw_text = (tg_raw / "references" / rel).read_text(encoding="utf-8")
            def_text = (tg_def / "references" / rel).read_text(encoding="utf-8")
            self.assertIn("<MASKED>", red_text)
            self.assertIn("[REDACTED_PHONE]", red_text)
            self.assertNotIn("CUSTOM_SECRET_XYZ", red_text)
            self.assertIn("CUSTOM_SECRET_XYZ", raw_text)
            self.assertIn("010-9999-8888", raw_text)
            self.assertIn("[REDACTED_PHONE]", def_text)
            self.assertNotIn("010-9999-8888", def_text)
        self.assertEqual(red_stats.get("CUSTOM_TERM"), 2)

    def test_ec01_ec02_ec04_ec05_security_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._assert_ec01_non_utf8_and_bom_redaction(root)

            outside = root / "outside_secret.txt"
            outside.write_text("TOP_SECRET", encoding="utf-8")
            symlink_workspace = root / "ws_sym"
            (symlink_workspace / "proj").mkdir(parents=True)
            (symlink_workspace / "proj" / "CLAUDE.md").symlink_to(outside)
            self.assertEqual(adapters.scanners.scan_workspace(symlink_workspace), [])

            tg_ec04 = root / "tg_ec04"
            bad_prompt = models.PromptRecord("../../escape", 10.0, "Claude Code", "history-jsonl", "proj", "s1", "/src", "hi")
            adapters.writers.write_public_prompts_showcase(tg_ec04, [bad_prompt])
            self.assertFalse((tg_ec04 / "prompts" / "escape.md").exists() or (tg_ec04 / "escape.md").exists())
            bad_traj = models.TrajectoryEvent("s1", 0, "../../escape", 10.0, "Claude Code", "proj", "user", "", "hi", "/src")
            adapters.writers.write_session_trajectory_archives(tg_ec04, {"s1": [bad_traj]}, known_repos=set())
            self.assertFalse((tg_ec04 / "escape.md").exists())

            tg_git, git_workspace = root / "tg_ec05", root / "ws_ec05"
            _create_sample_workspace(git_workspace)
            fake_commits = {
                "alpha-app": [models.GitCommitRecord(
                    hash="abc1234", date="2026-10-01 10:00:00", author="dev@corp.io",
                    signature_status="G", signer="Alice Real <alice.signer@private-corp.io>",
                    subject="feat: test", trailers="", repo_path=str(git_workspace / "alpha-app"),
                )]
            }
            with mock.patch("collector.pipeline.extract_git_commit_logs", return_value=fake_commits):
                pipeline.CollectCommand(git_workspace, tg_git, options=models.CollectOptions(include_global=False, sanitize=True)).execute()
            git_log_files = list((tg_git / "by-repo" / "alpha-app").rglob("GIT_LOG.md"))
            self.assertEqual(len(git_log_files), 1)
            self.assertNotIn("alice.signer@private-corp.io", git_log_files[0].read_text(encoding="utf-8"))

    def test_ec06_ec10_ec11_ec14_ec15_ec20_ec22_ec27_ec28_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            used = {"decision__proj__doc.md"}
            alt = syncer.resolve_unique_flat_filename("decision__proj__Doc.md", "workspace", "proj/Doc.md", "Doc.md", used)
            self.assertNotEqual(alt.casefold(), "decision__proj__doc.md")

            self._assert_ec10_references_redaction(root)

            with mock.patch("subprocess.run") as mock_run:
                adapters.ops.send_macos_notification('title" & do shell script "id', 'msg" \\ \n')
            called_argv = mock_run.call_args[0][0]
            self.assertIn("--", called_argv)
            self.assertNotIn("do shell script", called_argv[called_argv.index("-e") + 1])

            self.assertEqual(domain.text_utils.strip_nul_bytes("a\x00b"), "ab")
            cyc_a, cyc_b = root / "cyc_a", root / "cyc_b"
            cyc_a.symlink_to(cyc_b)
            cyc_b.symlink_to(cyc_a)
            self.assertIs(syncer.is_same_target_file(root, cyc_a), False)

            self.assertEqual(domain.text_utils.parse_timestamp(True)[1], 0.0)
            self.assertEqual(domain.text_utils.parse_timestamp(float("inf"))[1], 0.0)
            self.assertGreater(domain.text_utils.parse_timestamp(1_760_000_000_000_000_000)[1], 1_700_000_000.0)
            self.assertGreater(domain.text_utils.parse_timestamp(1_760_000_000_000_000)[1], 1_700_000_000.0)

            parser = cli.build_arg_parser()
            self.assertTrue(parser.parse_args(["--no-tasks", "--include-tasks"]).include_tasks)
            with self.assertRaises(SystemExit) as version_exit:
                parser.parse_args(["--version"])
            self.assertEqual(version_exit.exception.code, 0)
            with self.assertRaises(SystemExit) as mutual_exclusion_exit:
                parser.parse_args(["--install-launchd", "--uninstall-launchd"])
            self.assertEqual(mutual_exclusion_exit.exception.code, 2)
            for bad_cli in (["-f", "   "], ["-w", str(root / "no-such-ws"), "--skip-test"]):
                completed = subprocess.run([sys.executable, "-B", str(ENTRYPOINT_PATH), *bad_cli], capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, 2, f"expected exit 2 for {bad_cli}, got {completed.returncode}")

            reset_workspace, tg_rst = root / "ws_rst", root / "tg_rst"
            _create_sample_workspace(reset_workspace)
            pipeline.CollectCommand(reset_workspace, tg_rst, options=models.CollectOptions(include_global=False, sanitize=True)).execute()
            self.assertEqual(json.loads((tg_rst / "MANIFEST.json").read_text(encoding="utf-8"))["audit_warnings"], [])


class TestConcurrencyAndTOCTOU(unittest.TestCase):
    """CC-1 4프로세스 배타락 수집, CC-2 심링크 스왑 TOCTOU, CC-3 WAL 동시 읽기, CC-4 원자 하드링크."""

    def test_cc1_four_process_barrier_collect_with_git_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            multiprocessing_context = multiprocessing.get_context("spawn")
            barrier = multiprocessing_context.Barrier(4)
            queue = multiprocessing_context.Queue()
            workers = [
                multiprocessing_context.Process(
                    target=_mp_collect_worker, args=(str(workspace_dir), str(target), barrier, queue)
                )
                for _ in range(4)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=60)
                self.assertEqual(worker.exitcode, 0)

            results = [queue.get(timeout=5) for _ in range(4)]
            errors = [entry for entry in results if entry[0] != "ok"]
            self.assertEqual(errors, [], f"동시 프로세스 실패: {errors}")
            manifest = json.loads((target / "MANIFEST.json").read_text(encoding="utf-8"))
            for item in manifest["items"]:
                flat = target / item["flat_filename"]
                self.assertTrue(flat.is_file())
                self.assertEqual(hashlib.sha256(flat.read_bytes()).hexdigest()[:16], item["sha256"])

    def test_cc2_toctou_symlink_swap_attack_zero_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "central-docs"
            doc_path = workspace_dir / "proj" / "CLAUDE.md"
            doc_path.parent.mkdir(parents=True)
            outside_secret = root / "outside_secret.env"
            secret_token = "SECRET_TOCTOU_LEAK_TOKEN_987654321"
            outside_secret.write_text(f"API_KEY={secret_token}\n", encoding="utf-8")
            doc_path.write_text("# Safe Doc\nHello\n", encoding="utf-8")
            stop_event = threading.Event()

            def swapper() -> None:
                toggle = False
                while not stop_event.is_set():
                    temp_symlink = workspace_dir / "proj" / ".swap_tmp"
                    try:
                        if temp_symlink.exists() or temp_symlink.is_symlink():
                            temp_symlink.unlink()
                        if toggle:
                            temp_symlink.symlink_to(outside_secret)
                        else:
                            temp_symlink.write_text("# Safe Doc\nHello\n", encoding="utf-8")
                        os.replace(temp_symlink, doc_path)
                    except OSError:
                        pass
                    toggle = not toggle

            thread = threading.Thread(target=swapper, daemon=True)
            thread.start()
            try:
                opts = models.CollectOptions(include_global=False, sanitize=False)
                for _ in range(12):
                    pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
            finally:
                stop_event.set()
                thread.join(timeout=5)

            for out_file in target.rglob("*"):
                if out_file.is_file() and ".git" not in out_file.parts:
                    self.assertNotIn(secret_token.encode("ascii"), out_file.read_bytes())

    def test_cc3_sqlite_wal_concurrent_writer_and_readonly_reader(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "concurrent_wal.db"
            init_conn = sqlite3.connect(str(db_path))
            init_conn.execute("PRAGMA journal_mode=WAL")
            init_conn.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT)")
            init_conn.commit()
            init_conn.close()

            stop_event = threading.Event()
            writer_errors: list[str] = []

            def writer_loop() -> None:
                conn = sqlite3.connect(str(db_path), timeout=5.0)
                try:
                    for row_num in range(1, 121):
                        conn.execute("INSERT INTO logs VALUES (?, ?)", (row_num, f"row-{row_num}"))
                        conn.commit()
                        if row_num % 30 == 0:
                            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                except sqlite3.Error as exc:
                    writer_errors.append(str(exc))
                finally:
                    conn.close()
                    stop_event.set()

            thread = threading.Thread(target=writer_loop, daemon=True)
            thread.start()
            counts: list[int] = []
            read_deadline = time.monotonic() + 15.0
            while (not stop_event.is_set() or len(counts) < 20) and time.monotonic() < read_deadline:
                rows = adapters.io_adapters.read_sqlite_readonly(db_path, "SELECT COUNT(*) FROM logs")
                if rows:
                    counts.append(int(rows[0][0]))
                if stop_event.is_set() and len(counts) >= 20:
                    break
            thread.join(timeout=10)
            final_rows = adapters.io_adapters.read_sqlite_readonly(db_path, "SELECT COUNT(*) FROM logs")
            if final_rows:
                counts.append(int(final_rows[0][0]))
            self.assertEqual(writer_errors, [])
            self.assertTrue(counts, "read_sqlite_readonly가 WAL 행을 1건도 읽지 못함")
            self.assertEqual(counts, sorted(counts), "WAL 읽기 행 수가 비단조 감소함")
            self.assertEqual(counts[-1], 120)

    def test_cc4_atomic_hardlink_concurrent_reader_zero_enoent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            src_a, src_b, dst = root / "a.txt", root / "b.txt", root / "dest.txt"
            src_a.write_bytes(b"PAYLOAD_A")
            src_b.write_bytes(b"PAYLOAD_B")
            adapters.filesystem.atomic_hardlink_or_copy(src_a, dst)

            stop_event = threading.Event()
            reader_errors: list[str] = []
            seen_payloads: set[bytes] = set()

            def reader_loop() -> None:
                for read_index in range(5000):
                    try:
                        data = dst.read_bytes()
                        seen_payloads.add(data)
                        if data not in (b"PAYLOAD_A", b"PAYLOAD_B"):
                            reader_errors.append(f"corrupt:{data!r}")
                    except OSError as exc:
                        reader_errors.append(f"{type(exc).__name__}:{exc}")
                    if read_index >= 500 and len(seen_payloads) >= 2:
                        break
                stop_event.set()

            thread = threading.Thread(target=reader_loop, daemon=True)
            thread.start()
            flip = True
            while not stop_event.is_set():
                adapters.filesystem.atomic_hardlink_or_copy(src_b if flip else src_a, dst)
                flip = not flip
            thread.join(timeout=10)
            self.assertEqual(reader_errors, [], f"원자 하드링크 중 읽기 오류: {reader_errors[:5]}")
            self.assertEqual(seen_payloads, {b"PAYLOAD_A", b"PAYLOAD_B"})
            adapters.filesystem.atomic_hardlink_or_copy(src_b, dst)
            self.assertEqual(dst.read_bytes(), b"PAYLOAD_B")
            adapters.filesystem.atomic_hardlink_or_copy(src_a, dst)
            self.assertEqual(dst.read_bytes(), b"PAYLOAD_A")


if __name__ == "__main__":
    unittest.main()


# ======== 노트 ========
# 1 다중 프로세스 spawn 호환 워커
#   설명: macOS 기본 multiprocessing spawn 모드에서 피클 가능하도록 최상위 함수로 배치해 4프로세스 배타락 경쟁을 재현한다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.7, POSIX.1-2024 flock
#   개념: 다중 프로세스 배타락(flock), TOCTOU 심볼릭 링크 방어(O_NOFOLLOW)
