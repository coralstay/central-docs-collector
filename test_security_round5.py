# ---
# title: test_security_round5.py
# description: Round 5 독립 검증 21건(RCE·APFS 우회·락 심링크·권한·Fail-Closed·*.bak·정화·비UTF-8·ReDoS·깊은 JSON·NaN/Inf) 전수 회귀 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Round 5 독립 검증 에이전트들이 실증한 21건의 보안·신뢰성 결함(저장소 로컬 gpg.program RCE·gitdir 탈출·
#   ops 훅 실행, macOS APFS 대소문자 비구분 타겟 검증 우회·홈 상위 허용, 락 파일/디렉터리 심링크 추적·launchd /tmp 예측 경로,
#   하드코딩 0644 umask/0600 위반, 정화 설정 Fail-Open, 6채널 심링크/*.bak 격리 우회 및 중첩 타겟 심링크·flat_filename 탈출,
#   시크릿·PII·JSON KV·절단 PEM·PGP·URI 계정명 정화 우회, 무확장자/홀수 UTF-16LE/NFD 서로게이트 우회,
#   감사/매니페스트/push stderr 유출 및 hooks 시크릿 도트파일, O(N^3)/O(N^2) ReDoS, 깊은 JSON RecursionError·NaN/Inf 크래시)의
#   재발을 자동 회귀 게이트로 영구 차단한다.
#   참고 도서: 실용주의 프로그래머 (Defense in Depth·단일 정화 경계·"죽은 프로그램은 거짓말을 하지 않는다"),
#   굳코드 배드코드 Ch.4 (Fail-Safe), 데이터 중심 어플리케이션 설계 Ch.1·7 (신뢰성·격리),
#   Code Complete 2 Ch.8 (방어적 프로그래밍).
#   참고 표준: MITRE CWE-22/CWE-59/CWE-78/CWE-200/CWE-367/CWE-636/CWE-674/CWE-732/CWE-1333,
#   OWASP ASVS v5.0 V5.3.2/V14/V15.4.2, NIST SP 800-218 SSDF PW.4/PW.8, POSIX.1-2024 open(2) O_NOFOLLOW,
#   RFC 3629, RFC 3986, RFC 8259 §6.
# [동작] 각 결함 카테고리별 실제 공격 페이로드와 파일시스템/Git/SQLite 픽스처를 임시 격리 디렉터리에 구성해
#   차단·정화·선형 시간·비크래시 불변식을 단언한다.
# [확인] python3 -B -m unittest -v test_security_round5.py, /usr/bin/python3 -B -m unittest test_security_round5.py,
#   ruff check, source-header lint --strict로 검증한다.
# [한계] chmod 000 읽기 거부 검증은 non-root 실행 환경에서만 활성화된다.
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import (
    adapters,
    cleanup,
    domain,
    git_extractor,
    locking,
    models,
    ops,
    pipeline,
    syncer,
)


def _run_git(repo_dir: Path, args: list[str], input_text: str | None = None) -> str:
    """테스트 Git 픽스처 명령을 비대화형 타임아웃 보호 하에 실행한다."""
    completed = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        input=input_text,
        capture_output=True,
        text=True,
        check=True,
        stdin=None if input_text is not None else subprocess.DEVNULL,
        timeout=15,
    )
    return completed.stdout.strip()


def _init_plain_git_repo(repo_dir: Path, filename: str, message: str) -> None:
    """서명 비활성화된 테스트 Git 저장소 1개를 초기화하고 커밋 1건을 기록한다."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(repo_dir, ["init", "-b", "main"])
    _run_git(repo_dir, ["config", "user.name", "tester"])
    _run_git(repo_dir, ["config", "user.email", "tester@example.com"])
    _run_git(repo_dir, ["config", "commit.gpgsign", "false"])
    (repo_dir / filename).write_text("seed\n", encoding="utf-8")
    _run_git(repo_dir, ["add", filename])
    _run_git(repo_dir, ["commit", "--no-gpg-sign", "-m", message])


def _seed_sqlite_table(db_path: Path, ddl: str, insert_sql: str) -> None:
    """테스트용 SQLite 데이터베이스를 생성하고 커넥션을 즉시 정리한다."""
    connection = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        connection.execute(ddl)
        connection.execute(insert_sql)
        connection.commit()
    finally:
        connection.close()


class TestRound5SecurityRegressions(unittest.TestCase):  # ---- 1
    """Round 5 독립 검증 21건 결함의 근본 수정 전수 회귀 스위트."""

    def test_r5_git_extractor_blocks_gpg_rce_and_external_bak_gitdir_and_ops_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir = root / "workspace"
            evil_repo = workspace_dir / "evil-repo"
            _init_plain_git_repo(evil_repo, "a.txt", "init")
            rce_marker = root / "RCE_PWNED.txt"
            payload_script = root / "pwn.sh"
            payload_script.write_text(f"#!/bin/sh\necho PWNED > {rce_marker}\nexit 0\n", encoding="utf-8")
            payload_script.chmod(0o755)
            _run_git(evil_repo, ["config", "gpg.program", str(payload_script)])
            tree_hash = _run_git(evil_repo, ["rev-parse", "HEAD^{tree}"])
            forged_body = (
                f"tree {tree_hash}\nauthor t <t@example.com> 1700000000 +0000\n"
                "committer t <t@example.com> 1700000000 +0000\n"
                "gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQIzFAKE\n -----END PGP SIGNATURE-----\n\nforged commit\n"
            )
            forged_oid = _run_git(evil_repo, ["hash-object", "-t", "commit", "-w", "--stdin"], input_text=forged_body)
            _run_git(evil_repo, ["update-ref", "HEAD", forged_oid])

            outside_repo = root / "outside_private.bak"
            _init_plain_git_repo(outside_repo, "s.txt", "OUTSIDE_SECRET_COMMIT_MSG")
            gitdir_escape = workspace_dir / "gitdir-escape"
            gitdir_escape.mkdir()
            (gitdir_escape / ".git").write_text(f"gitdir: {outside_repo / '.git'}\n", encoding="utf-8")
            symlink_escape = workspace_dir / "symlink-escape"
            symlink_escape.mkdir()
            (symlink_escape / ".git").symlink_to(outside_repo / ".git")

            commits = git_extractor.extract_git_commit_logs(workspace_dir)
            self.assertFalse(rce_marker.exists())
            self.assertIn("evil-repo", commits)
            self.assertTrue(any("forged commit" in entry.subject for entry in commits["evil-repo"]))
            all_subjects = [entry.subject for entries in commits.values() for entry in entries]
            self.assertNotIn("OUTSIDE_SECRET_COMMIT_MSG", all_subjects)

            ops_target = root / "ops_target"
            _init_plain_git_repo(ops_target, "base.md", "base")
            hook_marker = root / "HOOK_PWNED.txt"
            hooks_dir = root / "evil_hooks"
            hooks_dir.mkdir()
            pre_commit = hooks_dir / "pre-commit"
            pre_commit.write_text(f"#!/bin/sh\necho HOOK > {hook_marker}\n", encoding="utf-8")
            pre_commit.chmod(0o755)
            _run_git(ops_target, ["config", "core.hooksPath", str(hooks_dir)])
            (ops_target / "new.md").write_text("# change\n", encoding="utf-8")
            self.assertTrue(ops.commit_local_git_snapshot(ops_target, 1, 0, 0))
            self.assertFalse(hook_marker.exists())

    def test_r5_cleanup_blocks_apfs_case_variants_and_home_ancestor_under_no_global(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home_apfs"
            workspace_dir = fake_home / "githubs"
            (workspace_dir / "important-repo").mkdir(parents=True)
            (fake_home / ".claude").mkdir(parents=True)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)

            case_candidates: list[tuple[Path, bool]] = [(root, False)]
            if sys.platform in {"darwin", "win32"}:
                case_candidates.extend([
                    (fake_home / "GITHUBS", True),
                    (fake_home / "GITHUBS" / "important-repo", True),
                    (Path(str(fake_home).upper()), True),
                    (fake_home / ".CLAUDE", True),
                ])
            for candidate_target, include_global in case_candidates:
                with self.assertRaises(ValueError, msg=f"must block {candidate_target}"):
                    cleanup.validate_target_dir(
                        workspace_dir, candidate_target, include_global=include_global, runtime_context=runtime_context
                    )

    def test_r5_locking_blocks_file_and_dir_symlinks_and_avoids_shared_temp_under_launchd(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_dir = root / "xdg_runtime"
            runtime_dir.mkdir()
            target_dir = root / "target"
            target_dir.mkdir()
            lock_path = adapters.env_paths.resolve_target_lock_path(target_dir, env={"XDG_RUNTIME_DIR": str(runtime_dir)})
            lock_path.parent.mkdir(mode=0o700, parents=True)
            victim_file = root / "victim_new_file.txt"
            lock_path.symlink_to(victim_file)

            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime_dir)}):
                with self.assertRaises(OSError), locking.ExclusiveFileLock(target_dir, timeout_seconds=1.0):
                    pass
                self.assertFalse(victim_file.exists())

                lock_path.unlink()
                lock_path.parent.rmdir()
                victim_dir = root / "victim_dir"
                victim_dir.mkdir(mode=0o755)
                os.chmod(victim_dir, 0o755)
                lock_path.parent.symlink_to(victim_dir)
                with self.assertRaises(PermissionError), locking.ExclusiveFileLock(target_dir, timeout_seconds=1.0):
                    pass
                self.assertEqual(stat.S_IMODE(victim_dir.stat().st_mode), 0o755)
                self.assertEqual(list(victim_dir.iterdir()), [])

            fake_home = root / "launchd_home"
            launchd_lock = adapters.env_paths.resolve_target_lock_path(
                target_dir, env={"HOME": str(fake_home), "LANG": "ko_KR.UTF-8", "PATH": "/usr/bin:/bin"}
            )
            shared_temp_fallback = adapters.env_paths.resolve_target_lock_path(
                target_dir, env={"HOME": str(fake_home), "TMPDIR": "/tmp"}
            )
            var_temp_fallback = adapters.env_paths.resolve_target_lock_path(
                target_dir, env={"HOME": str(fake_home), "TMPDIR": "/var/tmp"}
            )
            for resolved_lock in (launchd_lock, shared_temp_fallback, var_temp_fallback):
                self.assertFalse(str(resolved_lock).startswith(("/tmp/", "/private/tmp/", "/var/tmp/")))
                self.assertTrue(str(resolved_lock).startswith(str(fake_home)))

    def test_r5_atomic_writers_respect_umask_cap_0600_and_tighten_no_sanitize_and_plist(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "perm_home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            secret_doc = workspace_dir / "proj" / "CLAUDE.md"
            secret_doc.parent.mkdir(parents=True)
            secret_doc.write_text("sk-ant-api03-SECRET12345678901234567890\n", encoding="utf-8")
            os.chmod(secret_doc, 0o600)

            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            previous_umask = os.umask(0o077)
            try:
                pipeline.CollectCommand(
                    workspace_dir, target_dir, options=models.CollectOptions(include_global=False, sanitize=False),
                    runtime_context=runtime_context,
                ).execute()
            finally:
                os.umask(previous_umask)
            wide_files = [
                path for path in target_dir.rglob("*")
                if path.is_file() and (stat.S_IMODE(path.stat().st_mode) & 0o077) != 0
            ]
            self.assertEqual(wide_files, [])

            copied_private = root / "copied_private.md"
            adapters.filesystem.copy_file_atomic_if_changed(secret_doc, copied_private)
            self.assertEqual(stat.S_IMODE(copied_private.stat().st_mode), 0o600)

            ok_launchctl = subprocess.CompletedProcess(["launchctl"], 0, "", "")
            with mock.patch.object(sys, "platform", "darwin"), mock.patch("subprocess.run", return_value=ok_launchctl), contextlib.redirect_stdout(io.StringIO()):
                plist_path = ops.install_launchd_agent(interval_seconds=3600, runtime_context=runtime_context)
            self.assertEqual(stat.S_IMODE(plist_path.stat().st_mode), 0o600)

    def test_r5_fail_closed_custom_redaction_loader_aborts_on_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir = fake_home / "githubs"
            (workspace_dir / "proj").mkdir(parents=True)
            (workspace_dir / "proj" / "CLAUDE.md").write_text("SecretClientCorp\n", encoding="utf-8")

            bad_json = root / "bad_json.json"
            bad_json.write_text('{"rules": [{"category": "ORG", "terms": ["SecretClientCorp",]}]}', encoding="utf-8")
            with self.assertRaises(ValueError):
                pipeline.CollectCommand(
                    workspace_dir, root / "target_bad_json", options=models.CollectOptions(include_global=False, sanitize=True),
                    runtime_context=adapters.runtime.RuntimeContext(home_dir=fake_home, redaction_config_path=bad_json),
                )

            bad_schema = root / "bad_schema.json"
            bad_schema.write_text(json.dumps({"rules": "not-a-list"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                pipeline.CollectCommand(
                    workspace_dir, root / "target_bad_schema", options=models.CollectOptions(include_global=False, sanitize=True),
                    runtime_context=adapters.runtime.RuntimeContext(home_dir=fake_home, redaction_config_path=bad_schema),
                )

            with self.assertRaises(FileNotFoundError):
                pipeline.CollectCommand(
                    workspace_dir, root / "target_missing", options=models.CollectOptions(include_global=False, sanitize=True),
                    runtime_context=adapters.runtime.RuntimeContext(
                        home_dir=fake_home, env={"CENTRAL_DOCS_REDACTION_FILE": str(root / "missing.json")}, use_env_redaction=True,
                    ),
                )

            if os.geteuid() == 0:
                return
            unreadable_config = root / "unreadable.json"
            unreadable_config.write_text('{"rules": []}', encoding="utf-8")
            unreadable_config.chmod(0o000)
            try:
                self.assertRaises(
                    PermissionError,
                    pipeline.CollectCommand,
                    workspace_dir,
                    root / "target_unreadable",
                    models.CollectOptions(include_global=False, sanitize=True),
                    adapters.runtime.RuntimeContext(home_dir=fake_home, redaction_config_path=unreadable_config),
                )
            finally:
                unreadable_config.chmod(0o600)

    def test_r5_blocks_bak_quarantine_and_six_channel_symlink_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            (workspace_dir / "alpha-app").mkdir(parents=True)
            (workspace_dir / "alpha-app" / "CLAUDE.md").write_text("# Alpha\n", encoding="utf-8")

            bak_catalog = root / "ledger.md.bak"
            bak_catalog.write_text("INTERNAL_LEDGER_EXFIL_MARKER\n", encoding="utf-8")
            catalog_link = workspace_dir / "freeride" / "doctree" / "docs" / "VERIFIED_LIBRARY_CATALOG.md"
            catalog_link.parent.mkdir(parents=True)
            catalog_link.symlink_to(bak_catalog)

            outside_note = root / "outside_private_note.md"
            outside_note.write_text("OUTSIDE_PRIVATE_NOTE_EXFIL\n", encoding="utf-8")
            notes_dir = target_dir / "references" / "papers" / "notes"
            notes_dir.mkdir(parents=True)
            (notes_dir / "01-note.md").symlink_to(outside_note)

            bak_prompts = root / "old_prompts.jsonl.bak"
            bak_prompts.write_text(json.dumps({"timestamp_iso": "2026-01-01 00:00:00", "sort_ts": 1.0, "tool": "Claude Code", "channel": "h", "project": "p", "session_id": "s", "source_path": "/x", "prompt_text": "BAK_PROMPT_LEAK"}) + "\n", encoding="utf-8")
            (target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl").symlink_to(bak_prompts)
            bak_trajectories = root / "old_traj.jsonl.bak"
            bak_trajectories.write_text(json.dumps({"session_id": "s1", "step_index": 0, "timestamp_iso": "2026-01-01 00:00:00", "sort_ts": 1.0, "tool": "Claude Code", "project": "p", "role": "user", "tool_name": "", "content": "BAK_TRAJ_LEAK", "source_path": "/x"}) + "\n", encoding="utf-8")
            (target_dir / "trajectories" / "data").mkdir(parents=True)
            (target_dir / "trajectories" / "data" / "s1.jsonl").symlink_to(bak_trajectories)

            codex_home = fake_home / ".codex"
            codex_home.mkdir(parents=True)
            bak_mem_db = root / "codex_mem.sqlite.bak"
            _seed_sqlite_table(bak_mem_db, "CREATE TABLE stage1_outputs (thread_id TEXT, raw_memory TEXT, rollout_summary TEXT, generated_at TEXT)", "INSERT INTO stage1_outputs VALUES ('t1', 'EXFIL_BAK_MEM', 's', '2026-01-01')")
            (codex_home / "memories_1.sqlite").symlink_to(bak_mem_db)
            bak_prompt_db = root / "thread_history.sqlite.bak"
            _seed_sqlite_table(bak_prompt_db, "CREATE TABLE thread_items (thread_id TEXT, created_at_ms INT, item_type TEXT, item_json TEXT)", """INSERT INTO thread_items VALUES ('t1', 1700000000000, 'userMessage', '{"content":"EXFIL_BAK_CODEX_PROMPT"}')""")
            (codex_home / "thread_history_1.sqlite").symlink_to(bak_prompt_db)

            claude_home = fake_home / ".claude"
            (claude_home / "plans").mkdir(parents=True)
            bak_settings = root / "settings.json.bak"
            bak_settings.write_text('{"cleanupPeriodDays": 999}', encoding="utf-8")
            (claude_home / "settings.json").symlink_to(bak_settings)
            escape_plan = claude_home / "plans" / "escape.md"
            escape_plan.symlink_to(outside_note)

            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            pipeline.CollectCommand(
                workspace_dir, target_dir, options=models.CollectOptions(include_global=True, sanitize=True),
                runtime_context=runtime_context,
            ).execute()
            collected_text = "\n".join(
                path.read_text(encoding="utf-8", errors="ignore")
                for path in target_dir.rglob("*") if path.is_file() and not path.is_symlink()
            )
            for marker in ("INTERNAL_LEDGER_EXFIL_MARKER", "OUTSIDE_PRIVATE_NOTE_EXFIL", "BAK_PROMPT_LEAK", "BAK_TRAJ_LEAK", "EXFIL_BAK_MEM", "EXFIL_BAK_CODEX_PROMPT", "cleanupPeriodDays = 999"):
                self.assertNotIn(marker, collected_text)
            scope_map = syncer._build_allowed_roots_by_scope((workspace_dir.resolve(),), runtime_context)
            self.assertIsNone(syncer._resolve_safe_source(escape_plan, "global-claude", (workspace_dir.resolve(),), set(), allowed_roots_by_scope=scope_map))

    def test_r5_blocks_nested_target_dir_symlinks_and_writer_flat_filename_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            (workspace_dir / "alpha-app").mkdir(parents=True)
            (workspace_dir / "alpha-app" / "CLAUDE.md").write_text("# Alpha\n", encoding="utf-8")

            victim_notes = root / "victim_notes"
            victim_byrepo = root / "victim_byrepo"
            victim_prompts = root / "victim_prompts"
            for victim_dir in (victim_notes, victim_byrepo, victim_prompts):
                victim_dir.mkdir()
            (victim_notes / "victim.md").write_text("010-1234-5678 UNTOUCHED", encoding="utf-8")

            (target_dir / "references" / "papers").mkdir(parents=True)
            (target_dir / "references" / "papers" / "notes").symlink_to(victim_notes)
            (target_dir / "by-repo").mkdir(parents=True)
            (target_dir / "by-repo" / "alpha-app").symlink_to(victim_byrepo)
            (target_dir / "prompts").mkdir(parents=True)
            (target_dir / "prompts" / "data").symlink_to(victim_prompts)

            pipeline.CollectCommand(
                workspace_dir, target_dir, options=models.CollectOptions(include_global=True, sanitize=True),
                runtime_context=adapters.runtime.RuntimeContext(home_dir=fake_home),
            ).execute()
            self.assertEqual((victim_notes / "victim.md").read_text(encoding="utf-8"), "010-1234-5678 UNTOUCHED")
            self.assertEqual(list(victim_byrepo.iterdir()), [])
            self.assertEqual(list(victim_prompts.iterdir()), [])

            outside_seed = root / "outside_seed.md"
            outside_seed.write_text("SEED_DATA", encoding="utf-8")
            traversal_item = models.CollectedItem(
                "agent", "claude-md", "alpha-app", "workspace", str(outside_seed),
                "alpha-app/CLAUDE.md", "../../../../../outside_seed.md", ".md", 9, "2026", "abc",
            )
            adapters.writers.write_by_repo_structure_and_decisions_index(target_dir, workspace_dir, [traversal_item], [])
            adapters.writers.write_prompt_hierarchy_directory(target_dir, [traversal_item], [], {})
            self.assertFalse((target_dir.parent / "outside_seed.md").exists())

    def test_r5_secret_and_pii_redaction_patterns_json_kv_pem_pgp_and_username_masking(self) -> None:
        secret_samples = (
            ("STRIPE_API_KEY=live_1234567890abcdef123456", "live_1234567890abcdef123456"),
            ("GITHUB_ACCESS_TOKEN=tok_1234567890abcdef123456", "tok_1234567890abcdef123456"),
            ("AWS_SECRET_KEY=abcdef12345678901234567890", "abcdef12345678901234567890"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "EXAMPLEKEY"),
            ("secret_key=wJalrXUtnFEMI1234567/bPxRfiCYEXAMPLEKEY", "bPxRfiCYEXAMPLEKEY"),
            ("Authorization: bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "eyJ1c2Vy"),
            ("access_token=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c=", "eyJ1c2Vy"),
            ("aws_access_key_id=ASIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE"),
            ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\nlQOYBGSECRETKEYDATA==\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----", "SECRETKEYDATA"),
            ("password=SuperSecretProdPassword123456", "SuperSecretProdPassword123456"),
            ('{"api_key": "super_secret_prod_key_9876543210", "client_secret": "cs_prod_secret_1234567890"}', "super_secret_prod_key_9876543210"),
        )
        for sample_text, forbidden_token in secret_samples:
            cleaned = domain.redaction.sanitize_public_text(sample_text)
            self.assertNotIn(forbidden_token, cleaned)
            self.assertEqual(cleaned, domain.redaction.sanitize_public_text(cleaned))

        cleaned_json = domain.redaction.sanitize_json_value(
            {"api_key": "short_secret", "client_secret": "cs_prod_secret_1234567890"}, [], {}
        )
        self.assertEqual(cleaned_json, {"api_key": "[REDACTED_KEY]", "client_secret": "[REDACTED_KEY]"})

        fake_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + ("MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhgw\n" * 20)
            + "-----END RSA PRIVATE KEY-----\n" + ("trailing output line\n" * 30)
        )
        truncated_cleaned = domain.redaction.sanitize_public_text(
            domain.trajectory_formatter.summarize_tool_output("run_command", fake_pem)
        )
        self.assertNotIn("BEGIN RSA PRIVATE KEY", truncated_cleaned)
        self.assertNotIn("MIIEpAIBAAKCAQEA", truncated_cleaned)

        self.assertNotIn("Alice_Dev", domain.redaction.mask_home_username("/Users/Alice_Dev/secret/file.md", home_dir=Path("/Users/alice_dev")))
        self.assertNotIn("alice", domain.redaction.mask_home_username("file:///Users/alice%5Fdev/secret/file.md", home_dir=Path("/Users/alice_dev")).lower())
        self.assertNotIn("lice", domain.redaction.mask_home_username("file:///Users/%41lice%5Fdev/secret/file.md", home_dir=Path("/Users/alice_dev")).lower())
        self.assertNotIn("zack", domain.redaction.mask_home_username("Users-zack-githubs-myrepo", home_dir=Path("/Users/zack")).lower())

    def test_r5_non_utf8_extensionless_odd_utf16le_and_nfd_surrogate_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "enc_home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            (workspace_dir / "proj" / "hooks").mkdir(parents=True)
            (workspace_dir / "proj" / "hooks" / "deploy").write_bytes("key=AKIAIOSFODNN7EXAMPLE\n".encode("utf-16-le"))
            (workspace_dir / "proj" / "Dockerfile").write_bytes("ENV KEY=AKIAIOSFODNN7EXAMPLE\n".encode("utf-16-le"))
            (workspace_dir / "proj" / "hooks" / "notify").write_bytes("비밀회사 설정\n".encode("cp949"))
            (workspace_dir / "proj" / "CLAUDE.md").write_bytes(b"\n" + "key=AKIAIOSFODNN7EXAMPLE\n".encode("utf-16-le"))
            (workspace_dir / "proj" / "AGENTS.md").write_bytes(unicodedata.normalize("NFD", "비밀회사").encode("utf-8") + b"\xff")

            redaction_file = root / "redaction.json"
            redaction_file.write_text(json.dumps({"rules": [{"category": "ORG", "replacement": "[ORG]", "terms": ["비밀회사"]}]}), encoding="utf-8")
            pipeline.CollectCommand(
                workspace_dir, target_dir, options=models.CollectOptions(include_global=False, sanitize=True),
                runtime_context=adapters.runtime.RuntimeContext(home_dir=fake_home, redaction_config_path=redaction_file),
            ).execute()
            collected_bytes = b"".join(path.read_bytes() for path in target_dir.rglob("*") if path.is_file())
            self.assertNotIn(b"AKIAIOSFODNN7EXAMPLE", collected_bytes)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE".encode("utf-16-le"), collected_bytes)
            self.assertNotIn("비밀회사".encode("cp949"), collected_bytes)
            self.assertNotIn("비밀회사".encode(), collected_bytes)
            self.assertNotIn(unicodedata.normalize("NFD", "비밀회사").encode(), collected_bytes)

    def test_r5_sanitizes_audit_manifest_index_push_stderr_trajectories_and_blocks_hook_dotfiles(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "alice_secret_user"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            locked_dir = workspace_dir / "proj" / "locked_dir"
            locked_dir.mkdir(parents=True)
            (locked_dir / "CLAUDE.md").write_text("hi\n", encoding="utf-8")
            (workspace_dir / "proj" / "SecretClientCorp_design.md").write_text("# SecretClientCorp\n", encoding="utf-8")
            hooks_dir = workspace_dir / "proj" / "hooks"
            hooks_dir.mkdir(parents=True)
            for dotfile in (".envrc", ".git-credentials", ".pgpass", ".my.cnf"):
                (hooks_dir / dotfile).write_text("secret=1\n", encoding="utf-8")
                self.assertIsNone(adapters.scanners.classify_workspace_file(hooks_dir / dotfile, workspace_dir))

            claude_proj = fake_home / ".claude" / "projects" / "SecretClientCorp-proj"
            claude_proj.mkdir(parents=True)
            fake_pem = "-----BEGIN RSA PRIVATE KEY-----\n" + ("MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhgw\n" * 20) + "-----END RSA PRIVATE KEY-----\n" + ("after\n" * 30)
            (claude_proj / "SecretClientCorp-sess-alice_secret_user.jsonl").write_text(
                "\n".join([
                    json.dumps({"type": "user", "sessionId": "SecretClientCorp-sess-alice_secret_user", "cwd": str(workspace_dir / "proj"), "timestamp": "2026-12-01T10:00:00Z", "message": {"role": "user", "content": "run check"}}),
                    json.dumps({"type": "assistant", "sessionId": "SecretClientCorp-sess-alice_secret_user", "cwd": str(workspace_dir / "proj"), "timestamp": "2026-12-01T10:00:01Z", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu1", "name": "Bash", "input": {"command": "cat key"}}]}}),
                    json.dumps({"type": "user", "sessionId": "SecretClientCorp-sess-alice_secret_user", "cwd": str(workspace_dir / "proj"), "timestamp": "2026-12-01T10:00:02Z", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": fake_pem}]}}),
                ]) + "\n", encoding="utf-8",
            )
            redaction_file = root / "redaction.json"
            redaction_file.write_text(json.dumps({"rules": [{"category": "ORG", "replacement": "[ORG]", "terms": ["SecretClientCorp"]}]}), encoding="utf-8")
            locked_dir.chmod(0o000)
            try:
                pipeline.CollectCommand(
                    workspace_dir, target_dir, options=models.CollectOptions(include_global=True, sanitize=True),
                    runtime_context=adapters.runtime.RuntimeContext(home_dir=fake_home, redaction_config_path=redaction_file),
                ).execute()
            finally:
                locked_dir.chmod(0o755)
            all_output = "\n".join(path.read_text(encoding="utf-8", errors="ignore") for path in target_dir.rglob("*") if path.is_file())
            self.assertNotIn("alice_secret_user", all_output)
            self.assertNotIn("SecretClientCorp", all_output)
            self.assertNotIn("MIIEpAIBAAKCAQEA", all_output)

            stdout_capture = io.StringIO()
            with mock.patch.object(ops, "_run_git_command", side_effect=[
                subprocess.CompletedProcess(["git"], 0, "https://github.com/org/repo.git\n", ""),
                subprocess.CompletedProcess(["git"], 128, "", "fatal: repository 'https://user:ghp_1234567890abcdefghijklmnopqrstuvwxyz@github.com/org/repo.git/' not found\n"),
            ]), contextlib.redirect_stdout(stdout_capture):
                ops._push_to_origin_remote("git", target_dir)
            self.assertNotIn("ghp_1234567890", stdout_capture.getvalue())
            self.assertIn("[REDACTED_AUTH]@", stdout_capture.getvalue())

    def test_r5_linear_redos_resistance_deep_json_and_non_finite_rfc8259_floats(self) -> None:
        pattern_map = {category: pattern for category, pattern, _ in domain.config.REDACTION_PATTERNS}
        redos_cases = (
            ("USER_REQUEST_RE", domain.config.USER_REQUEST_RE, "<USER_REQUEST>" + (" " * 20000) + "x"),
            ("CURSOR_QUERY_RE", domain.config.CURSOR_QUERY_RE, "<user_query>" + (" " * 20000) + "x"),
            ("CURSOR_TS_RE", domain.config.CURSOR_TS_RE, "<timestamp>" + (" " * 20000) + "x"),
            ("URL_BASIC_AUTH", pattern_map["URL_BASIC_AUTH"], "a" * 50000),
            ("EMAIL_RE", domain.config.EMAIL_RE, "a@" + ("a." * 10000) + "1"),
            ("PRIVATE_KEY", pattern_map["PRIVATE_KEY"], "-----BEGIN PRIVATE KEY-----" * 2000),
        )
        for label, pattern, payload in redos_cases:
            started = time.monotonic()
            pattern.search(payload)
            self.assertLess(time.monotonic() - started, 0.25, f"ReDoS exceeded budget on {label}")
        started_sanitize = time.monotonic()
        domain.redaction.sanitize_public_text("-----BEGIN PRIVATE KEY-----" * 2000)
        self.assertLess(time.monotonic() - started_sanitize, 0.25)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            deep_payload = ("[" * 1200) + '"sk-ant-api03-DEEPSECRET12345678901234567890"' + ("]" * 1200)
            for suffix in (".json", ".jsonl"):
                source_path, dest_path = root / f"deep{suffix}", root / f"out{suffix}"
                source_path.write_text(deep_payload + ("\n" if suffix == ".jsonl" else ""), encoding="utf-8")
                adapters.filesystem.sanitize_collected_file(source_path, dest_path, [], {})
                self.assertNotIn("DEEPSECRET", dest_path.read_text(encoding="utf-8"))

            nested_obj: object = "sk-ant-api03-DIRECTSECRET12345678901234567890"
            for _ in range(1200):
                nested_obj = [nested_obj]
            cleaned_nested = domain.redaction.sanitize_json_value(nested_obj, [], {})
            cursor_obj = cleaned_nested
            for _ in range(1200):
                cursor_obj = cursor_obj[0]  # type: ignore[index]
            self.assertEqual(cursor_obj, "[REDACTED_API_KEY]")

            self.assertEqual(models._int_field({"count": float("inf")}, "count"), 0)
            self.assertEqual(models._int_field({"count": float("nan")}, "count"), 0)
            self.assertEqual(pipeline._coerce_manifest_int(float("inf")), 0)
            self.assertEqual(pipeline._coerce_manifest_int(float("nan")), 0)
            traj_dir = root / "inf_traj"
            traj_dir.mkdir()
            (traj_dir / "s1.jsonl").write_text('{"session_id":"s1","step_index":Infinity,"role":"user","content":"hi"}\n', encoding="utf-8")
            self.assertEqual(adapters.extractors.load_existing_trajectory_events(traj_dir)["s1"][0].step_index, 0)


if __name__ == "__main__":
    unittest.main()


# ======== 노트 ========
# 1 Round 5 21건 독립 검증 결함 영구 회귀 게이트
#   설명: Git gpg.program RCE·gitdir 탈출·ops 훅, macOS APFS 대소문자 우회·홈 상위 허용, 락 심링크·launchd /tmp,
#     umask/0600 권한, Fail-Closed 정화 로더, 6채널 심링크/*.bak·중첩 타겟 심링크·flat_filename 탈출,
#     다계층 정화 우회, 무확장자/홀수 UTF-16LE/NFD 서로게이트, 감사/로그 유출, O(N^3)/O(N^2) ReDoS,
#     깊은 JSON RecursionError 및 RFC 8259 비유한 부동소수점(Infinity/NaN)을 전수 검증한다.
#   관련: MITRE CWE-22/CWE-59/CWE-78/CWE-200/CWE-367/CWE-636/CWE-674/CWE-732/CWE-1333, OWASP ASVS v5.0, NIST SP 800-218
#   개념: 심층 방어 회귀 게이트, Fail-Closed 검증, 선형 시간 ReDoS 방어
