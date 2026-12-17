# ---
# title: test_central_docs_collector.py
# description: central-docs-collector.py의 시크릿 차단·분류·평탄화·프롬프트 추출 등을 검증하는 단위·통합 테스트 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] central-docs-collector.py의 시크릿 차단, 6대 관점 분류, 평탄화, 프롬프트·궤적 추출,
#   공개 정화, 멱등성·결정성·경계 안전성 불변식이 코드 변경 시 회귀하지 않도록 고정한다.
# [동작] 격리된 임시 워크스페이스와 모의 글로벌 AI 경로를 준비해 단위·통합·회귀 시나리오를 실행하고
#   출력 파일 구조, 바이트 동일성, 보안 차단, AST 명세표 일치 여부를 단언한다.
# [확인] python3 -m unittest test_central_docs_collector.py, pytest -p no:cacheprovider, central-docs --test로 검증한다.
# [한계] 실제 시스템 launchd 등록과 외부 원격 Git push는 실행하지 않고 모킹 또는 로컬 bare 저장소로 대체한다.
#   대규모 무작위 입력에 대한 프로퍼티 기반 검증은 test_properties_central_docs_collector.py가 담당한다.
from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

UTC = timezone.utc

# 하이픈이 포함된 central-docs-collector.py 모듈 동적 로드
MODULE_PATH = Path(__file__).resolve().parent / "central-docs-collector.py"
spec = importlib.util.spec_from_file_location("central_docs_collector", MODULE_PATH)
assert spec is not None and spec.loader is not None
collector = importlib.util.module_from_spec(spec)
sys.modules["central_docs_collector"] = collector
spec.loader.exec_module(collector)  # ---- 1


class TestSecurityAndExclusionFilters(unittest.TestCase):
    """시크릿/인증정보 차단 및 제외 디렉터리 필터 테스트"""

    def test_blocks_secret_and_sensitive_files(self) -> None:  # ---- 2
        blocked_samples = [
            Path("/repo/.env"),
            Path("/repo/.env.local"),
            Path("/repo/.env.production"),
            Path("/repo/credentials.json"),
            Path("/repo/token.json"),
            Path("/Users/user/.claude/.claude.json"),
            Path("/Users/user/.gemini/antigravity-oauth-token"),
            Path("/Users/user/.gemini/jetski-standalone-oauth-token"),
            Path("/repo/certs/private.pem"),
            Path("/repo/certs/server.key"),
            Path("/Users/user/.claude/settings.json.bak.1791014467"),
            Path("/Users/user/.gemini/conversation_summaries.db"),
            Path("/Users/user/.gemini/conversation_summaries.db-wal"),
            Path("/repo/.DS_Store"),
        ]
        for p in blocked_samples:
            with self.subTest(path=p):
                self.assertTrue(collector.is_secret_or_blocked(p), f"Should block secret/cache file: {p}")

    def test_allows_safe_policy_and_history_files(self) -> None:
        allowed_samples = [
            Path("/repo/.env.example"),
            Path("/repo/SECURITY.md"),
            Path("/repo/.gitleaks.toml"),
            Path("/repo/CLAUDE.md"),
            Path("/Users/user/.claude/history.jsonl"),
            Path("/Users/user/.claude/settings.json"),
            Path("/repo/backlog/decisions/decision-2 - Drive-인증은-OAuth-테스트-모드-수동-실행.md"),
            Path("/repo/hooks/protect_secrets.py"),
            Path("/repo/docs/oauth-setup.md"),
        ]
        for p in allowed_samples:
            with self.subTest(path=p):
                self.assertFalse(collector.is_secret_or_blocked(p), f"Should allow safe file: {p}")


class TestWorkspaceClassification(unittest.TestCase):
    """6대 엔지니어링·AI 관점별 파일 분류 테스트"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _touch(self, rel_path: str, content: str = "sample") -> Path:
        file_path = self.ws / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_classifies_decisions(self) -> None:
        p1 = self._touch("proj/backlog/decisions/decision-1 - 아키텍처-결정.md")
        p2 = self._touch("proj/backlog/config.yml")
        p3 = self._touch("proj/design/3-아키텍처-설계서/05-설계-결정.md")
        p4 = self._touch("proj/backlog/docs/doc-1 - 검증-로그.md")
        p4_dec = self._touch("proj/backlog/docs/doc-4 - 플랫폼-전환-결정-기록.md")
        p5 = self._touch("proj/backlog/drafts/draft-1 - 초안.md")
        p6 = self._touch("proj/backlog/milestones/m-0 - 마일스톤.md")
        p7 = self._touch("proj/backlog/tasks/task-1 - OAuth-구현.md")
        p7_done = self._touch("proj/backlog/completed/gf-43 - 완료-태스크.md")
        p7_index = self._touch("proj/backlog/work-order.md")
        p8 = self._touch("proj/modules/vpc/Lesson-and-learn.md")

        self.assertEqual(collector.classify_workspace_file(p1, self.ws), ("decision", "backlog-decision"))
        self.assertEqual(collector.classify_workspace_file(p2, self.ws), ("decision", "backlog-config"))
        self.assertEqual(collector.classify_workspace_file(p3, self.ws), ("decision", "architecture-decision"))
        self.assertEqual(collector.classify_workspace_file(p4, self.ws), ("design", "backlog-doc"))
        self.assertEqual(collector.classify_workspace_file(p4_dec, self.ws), ("decision", "architecture-decision"))
        self.assertEqual(collector.classify_workspace_file(p5, self.ws), ("decision", "backlog-draft"))
        self.assertEqual(collector.classify_workspace_file(p6, self.ws), ("decision", "backlog-milestone"))
        self.assertEqual(collector.classify_workspace_file(p7, self.ws), ("decision", "backlog-task"))
        self.assertEqual(collector.classify_workspace_file(p7_done, self.ws), ("decision", "backlog-task"))
        self.assertEqual(collector.classify_workspace_file(p7_index, self.ws), ("decision", "backlog-index"))
        self.assertIsNone(collector.classify_workspace_file(p7, self.ws, include_tasks=False))
        self.assertEqual(collector.classify_workspace_file(p8, self.ws), ("decision", "lesson-learned"))

    def test_classifies_prompts(self) -> None:
        p1 = self._touch("tracer/PROMPT_SPEC.md")
        self.assertEqual(collector.classify_workspace_file(p1, self.ws), ("prompt", "prompt-spec"))

    def test_classifies_agents_and_rules(self) -> None:
        p1 = self._touch("proj/CLAUDE.md")
        p2 = self._touch("proj/GEMINI.md")
        p3 = self._touch("proj/AGENTS.md")
        p4 = self._touch("proj/.claude-code-agile-hooks.json")
        p5 = self._touch("proj/context/.cursorrules")
        p6 = self._touch("proj/context/.github/copilot-instructions.md")

        self.assertEqual(collector.classify_workspace_file(p1, self.ws), ("agent", "agent-doc"))
        self.assertEqual(collector.classify_workspace_file(p2, self.ws), ("agent", "agent-doc"))
        self.assertEqual(collector.classify_workspace_file(p3, self.ws), ("agent", "agent-doc"))
        self.assertEqual(collector.classify_workspace_file(p4, self.ws), ("agent", "agent-config"))
        self.assertEqual(collector.classify_workspace_file(p5, self.ws), ("agent", "agent-config"))
        self.assertEqual(collector.classify_workspace_file(p6, self.ws), ("agent", "agent-doc"))

    def test_classifies_skills_commands_and_hooks(self) -> None:
        command_path = self._touch("proj/.claude/commands/review-full.md")
        p_skl = self._touch("proj/.agents/skills/fuzzing/SKILL.md")
        p_hok = self._touch("proj/hooks/pre_commit_check.py")
        p_sec_hok = self._touch("proj/hooks/protect_secrets.py")
        p_git_hok = self._touch("proj/template/hooks/prepare-commit-msg")
        # 프론트엔드 UI 훅이나 훅 테스트 파일은 제외되어야 함
        p_ui_hook = self._touch("proj/frontend/src/hooks/useAuth.ts")
        p_test_hook = self._touch("proj/hooks/test_pre_commit.py")

        self.assertEqual(collector.classify_workspace_file(command_path, self.ws), ("skill", "claude-command"))
        self.assertEqual(collector.classify_workspace_file(p_skl, self.ws), ("skill", "agent-skill"))
        self.assertEqual(collector.classify_workspace_file(p_hok, self.ws), ("skill", "project-hook"))
        self.assertEqual(collector.classify_workspace_file(p_sec_hok, self.ws), ("skill", "project-hook"))
        self.assertEqual(collector.classify_workspace_file(p_git_hok, self.ws), ("skill", "project-hook"))
        self.assertIsNone(collector.classify_workspace_file(p_ui_hook, self.ws))
        self.assertIsNone(collector.classify_workspace_file(p_test_hook, self.ws))

    def test_classifies_design_and_ops_security(self) -> None:
        p_dsg = self._touch("proj/design/1-제안서/01-배경과-문제.md")
        p_dot = self._touch("proj/design/diagrams/01-arch.dot")
        p_diag_dot = self._touch("proj/diagrams/architecture.dot")
        p_tla = self._touch("proj/specs/modules/vpc/spec.tla")
        tla_config_path = self._touch("proj/specs/modules/vpc/spec.cfg")
        p_str = self._touch("proj/PROJECT_STRUCTURE.md")
        p_rdm = self._touch("proj/README.md")
        p_tip = self._touch("proj/tips/snippets.md")
        p_tip_reg = self._touch("proj/tips/snippets_registry.json")
        p_doc = self._touch("proj/docs/architecture.md")
        p_doc_json = self._touch("proj/docs/TREE_METADATA.json")
        doctree_config_path = self._touch("freeride/doctree/config/category_tree.yaml")
        p_exp = self._touch("proj/실험방법참고.md")
        p_sec = self._touch("proj/.gitleaks.toml")
        p_trv = self._touch("proj/.trivy.yaml")
        p_rego = self._touch("proj/policy/s3_public_access.rego")
        p_slo = self._touch("proj/live/example-dev/SLO.md")
        p_dc_prod = self._touch("proj/deploy/docker-compose.prod.yml")
        p_k8s = self._touch("proj/deploy/k8s/base/kustomization.yaml")
        p_infracost = self._touch("proj/infracost-usage.yml")
        p_ci = self._touch("proj/.github/workflows/ci.yml")
        p_wf_lbl = self._touch("proj/.github/workflows/labeler.yml")
        p_dep = self._touch("proj/.github/dependabot.yml")

        self.assertEqual(collector.classify_workspace_file(p_dsg, self.ws), ("design", "design-doc"))
        self.assertEqual(collector.classify_workspace_file(p_dot, self.ws), ("design", "design-diagram-spec"))
        self.assertEqual(collector.classify_workspace_file(p_diag_dot, self.ws), ("design", "design-diagram-spec"))
        self.assertEqual(collector.classify_workspace_file(p_tla, self.ws), ("design", "formal-spec"))
        self.assertEqual(collector.classify_workspace_file(tla_config_path, self.ws), ("design", "formal-spec"))
        self.assertEqual(collector.classify_workspace_file(p_str, self.ws), ("design", "architecture-doc"))
        self.assertEqual(collector.classify_workspace_file(p_rdm, self.ws), ("design", "project-readme"))
        self.assertEqual(collector.classify_workspace_file(p_tip, self.ws), ("design", "engineering-tip"))
        self.assertEqual(collector.classify_workspace_file(p_tip_reg, self.ws), ("design", "engineering-tip"))
        self.assertEqual(collector.classify_workspace_file(p_doc, self.ws), ("design", "design-doc"))
        self.assertEqual(collector.classify_workspace_file(p_doc_json, self.ws), ("design", "design-doc"))
        self.assertEqual(collector.classify_workspace_file(doctree_config_path, self.ws), ("design", "impl-convention"))
        self.assertEqual(collector.classify_workspace_file(p_exp, self.ws), ("design", "workspace-doc"))
        self.assertEqual(collector.classify_workspace_file(p_sec, self.ws), ("ops-sec", "security-policy"))
        self.assertEqual(collector.classify_workspace_file(p_trv, self.ws), ("ops-sec", "security-policy"))
        self.assertEqual(collector.classify_workspace_file(p_rego, self.ws), ("ops-sec", "security-policy"))
        self.assertEqual(collector.classify_workspace_file(p_slo, self.ws), ("ops-sec", "slo-spec"))
        self.assertEqual(collector.classify_workspace_file(p_dc_prod, self.ws), ("ops-sec", "ops-config"))
        self.assertEqual(collector.classify_workspace_file(p_k8s, self.ws), ("ops-sec", "ops-config"))
        self.assertEqual(collector.classify_workspace_file(p_infracost, self.ws), ("ops-sec", "ops-config"))
        self.assertEqual(collector.classify_workspace_file(p_ci, self.ws), ("ops-sec", "ci-workflow"))
        self.assertEqual(collector.classify_workspace_file(p_wf_lbl, self.ws), ("ops-sec", "ci-workflow"))
        self.assertEqual(collector.classify_workspace_file(p_dep, self.ws), ("ops-sec", "repo-governance"))

    def _init_git_repo_with_commit(self, repo_dir: Path, message: str) -> None:
        repo_dir.mkdir(parents=True, exist_ok=True)
        (repo_dir / "sample.txt").write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True)
        subprocess.run(
            [
                "git", "-C", str(repo_dir),
                "-c", "commit.gpgsign=false", "-c", "user.name=tester", "-c", "user.email=t@local",
                "commit", "-q", "-m", message,
            ],
            check=True,
        )

    def test_excludes_worktrees_and_external_book_samples(self) -> None:
        excluded_rel_paths = (
            "factory/components/agent-orchestrator-wt/AO-6/backlog/decisions/decision-1.md",
            "cpp/contents/linux/tlpi-dist/Makefile",
            "tracer/references/ebpf-docs-master/hooks/doc.md",
            "fzf/.github/workflows/linux.yml",
            "freeride/handcrafted-python/sample/round2/pages/p01/vlm_only.md",
            "freeride/devOps-LifeCycle/content_data/docs-podman/1page.md",
            "freeride/.opensource/cpython/v3.12.13/README.md",
            "freeride/.opensource/Pro-Spring-7/main/README.adoc",
        )
        for rel_path in excluded_rel_paths:
            self.assertIsNone(collector.classify_workspace_file(self._touch(rel_path), self.ws))

        # scan_workspace 및 COVERAGE_AUDIT 모두 .opensource 하위를 프루닝하고 정상 프로젝트는 수집해야 함
        self._touch("my-proj/README.md", "# My Proj\n")
        scanned = collector.scan_workspace(self.ws)
        self.assertTrue(any(rel == "my-proj/README.md" for *_, rel in scanned))
        self.assertTrue(all(".opensource" not in rel for *_, rel in scanned))

        # extract_git_commit_logs도 .opensource 내부 git 클론은 프루닝하고 정상 저장소만 수집해야 함
        self._init_git_repo_with_commit(self.ws / "freeride" / ".opensource" / "fake-oss", "chore: external oss commit")
        self._init_git_repo_with_commit(self.ws / "my-proj", "feat: owned project commit")
        commits_by_repo = collector.extract_git_commit_logs(self.ws)
        self.assertIn("my-proj", commits_by_repo)
        self.assertTrue(all(".opensource" not in bucket for bucket in commits_by_repo))
        with tempfile.TemporaryDirectory() as td:
            collected_items = [
                collector.CollectedItem(
                    category=cat, subcategory=sub, project=proj, origin_scope=scope,
                    source_path=str(file_path), display_rel_path=rel,
                    flat_filename=collector.build_flat_filename(cat, scope, rel),
                    extension=file_path.suffix.lower(), size_bytes=file_path.stat().st_size,
                    modified_at="2026-12-11 00:00", sha256="0" * 16,
                )
                for file_path, cat, sub, proj, scope, rel in scanned
            ]
            _, audit_warnings = collector.generate_coverage_audit_markdown(
                target_dir=Path(td), workspace_root=self.ws, items=collected_items,
                prompt_count=0, preserved_prompt_count=0, commits_by_repo={}, prev_stats={}, include_global=False,
            )
            self.assertEqual(audit_warnings, [])


class TestFlatFilenameGeneration(unittest.TestCase):
    """단일 폴더 평탄화 파일명 규칙 및 macOS 255바이트 안전 축약 테스트"""

    def test_preserves_korean_decision_title_and_extension(self) -> None:
        rel = "coralstay-software-factory/backlog/decisions/decision-1 - Plan-Review-Go의-go는-서명-커밋으로-기록한다.md"
        flat = collector.build_flat_filename("decision", "workspace", rel)
        self.assertTrue(flat.startswith("decision__coralstay-software-factory__backlog__decisions__decision-1_-_"))
        self.assertTrue(flat.endswith(".md"))

    def test_shortens_only_synced_uuid_bucket_directory(self) -> None:
        bucket = "11111111-2222-4333-8444-555555555555_aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        rel = f"~/.claude/skills/synced/{bucket}/deep-research/SKILL.md"
        flat = collector.build_flat_filename("skill", "global-claude", rel)
        self.assertEqual(flat, "skill__claude__skills__synced__11111111__deep-research__SKILL.md")

    def test_shortens_36char_uuid_brain_directory(self) -> None:
        conv_uuid = "00000000-1111-4222-8333-444444444444"
        rel = f"~/.gemini/antigravity/brain/{conv_uuid}/implementation_plan.md"
        flat = collector.build_flat_filename("agent", "global-antigravity", rel)
        self.assertEqual(flat, "agent__gemini__antigravity__brain__00000000__implementation_plan.md")

    def test_truncates_utf8_bytes_safely_within_limit(self) -> None:
        long_title = "가나다라마바사아자차카타파하" * 10
        rel = f"project/backlog/decisions/decision-99 - {long_title}.md"
        flat = collector.build_flat_filename("decision", "workspace", rel, max_bytes=240)
        encoded = flat.encode("utf-8")
        self.assertLessEqual(len(encoded), 240)
        self.assertTrue(flat.endswith(".md"))
        self.assertIn("~", flat)


class TestPromptExtractionAndEndToEndCollection(unittest.TestCase):
    """Claude/Antigravity 프롬프트 추출 및 전체 수집 파이프라인 통합 테스트"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ws = self.root / "githubs"
        self.target = self.root / "central-docs"
        self.mock_claude = self.root / ".claude"
        self.mock_gemini = self.root / ".gemini"

        self.ws.mkdir(parents=True)
        self.mock_claude.mkdir(parents=True)
        self.mock_gemini.mkdir(parents=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _seed_claude_prompt_fixtures(self) -> None:
        (self.mock_claude / "history.jsonl").write_text(
            json.dumps({
                "display": "첫 번째 클로드 프롬프트입니다", "timestamp": 1790000000000,
                "project": str(self.ws / "my-proj"), "sessionId": "sess-111",
            }, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        proj_trans = self.mock_claude / "projects" / "my-proj" / "sess-222.jsonl"
        proj_trans.parent.mkdir(parents=True)
        proj_trans.write_text(
            "\n".join([
                json.dumps({"type": "user", "timestamp": "2026-10-20T10:00:00Z", "cwd": str(self.ws / "my-proj"), "sessionId": "sess-222", "message": {"role": "user", "content": [{"type": "text", "text": "트랜스크립트 내부 프롬프트"}]}}, ensure_ascii=False),
                json.dumps({"type": "user", "timestamp": "2026-10-20T10:01:00Z", "cwd": str(self.ws / "my-proj"), "sessionId": "sess-222", "message": {"role": "user", "content": [{"type": "tool_result", "content": "ok"}]}}, ensure_ascii=False),
                json.dumps({"type": "user", "timestamp": "2026-10-20T10:02:00Z", "cwd": str(self.ws / "my-proj"), "sessionId": "sess-222", "message": {"role": "user", "content": '<agent-message from="sub1">hand-back</agent-message>'}}, ensure_ascii=False),
            ]) + "\n",
            encoding="utf-8",
        )
        subagent_trans = self.mock_claude / "projects" / "my-proj" / "sess-222" / "subagents" / "agent-abc.jsonl"
        subagent_trans.parent.mkdir(parents=True)
        subagent_trans.write_text(
            json.dumps({"type": "user", "timestamp": "2026-10-20T10:03:00Z", "cwd": str(self.ws / "my-proj"), "sessionId": "sess-222", "message": {"role": "user", "content": "You are implementing subagent task"}}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        mem_dir = self.mock_claude / "projects" / "my-proj" / "memory"
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / "MEMORY.md").write_text("# 프로젝트 메모리\n", encoding="utf-8")
        (mem_dir / "conflict-decisions.md").write_text("# 충돌 결정\n", encoding="utf-8")
        backup_dir = self.mock_claude / "hooks-logs" / "transcript_backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        (backup_dir / "backup-1.jsonl").write_text(
            json.dumps({"type": "user", "timestamp": "2026-10-20T11:00:00Z", "cwd": str(self.ws / "my-proj"), "sessionId": "sess-backup", "message": {"role": "user", "content": "백업 트랜스크립트 프롬프트"}}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def _seed_antigravity_prompt_fixtures(self) -> None:
        agy_conv_dir = self.mock_gemini / "antigravity-cli" / "brain" / "conv-333"
        agy_logs = agy_conv_dir / ".system_generated" / "logs"
        agy_logs.mkdir(parents=True)
        scratch_dir = agy_conv_dir / "scratch"
        scratch_dir.mkdir(parents=True)
        (scratch_dir / "verifier.md").write_text("# 스크래치 검증 보고서\n", encoding="utf-8")
        (agy_logs / "transcript.jsonl").write_text(
            json.dumps({
                "step_index": 0, "type": "USER_INPUT", "created_at": "2026-10-29T05:01:05Z",
                "content": "<USER_REQUEST>\n안티그래비티 프롬프트 테스트\n</USER_REQUEST>\n<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA>",
            }, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        agy_hist = self.mock_gemini / "antigravity-cli" / "history.jsonl"
        agy_hist.write_text(
            "\n".join([
                json.dumps({"display": "안티그래비티 프롬프트 테스트", "timestamp": "2026-10-29T05:00:00Z", "workspace": str(self.ws / "my-proj"), "conversationId": "conv-333"}, ensure_ascii=False),
                json.dumps({"display": "/usage", "timestamp": "2026-10-29T05:02:00Z", "workspace": str(self.ws / "my-proj"), "conversationId": "conv-333"}, ensure_ascii=False),
            ]) + "\n",
            encoding="utf-8",
        )

    def test_extracts_prompts_and_collects_all_into_sibling_target(self) -> None:
        dec_file = self.ws / "my-proj" / "backlog" / "decisions" / "decision-1 - DB-선정.md"
        dec_file.parent.mkdir(parents=True)
        dec_file.write_text("# PostgreSQL 채택\n", encoding="utf-8")
        (self.ws / "my-proj" / ".gitleaks.toml").write_text("[allowlist]\n", encoding="utf-8")
        (self.ws / "my-proj" / ".env").write_text("DB_PASSWORD=supersecret\n", encoding="utf-8")

        self._seed_claude_prompt_fixtures()
        self._seed_antigravity_prompt_fixtures()

        with mock.patch.object(collector, "CLAUDE_HOME", self.mock_claude), \
             mock.patch.object(collector, "GEMINI_HOME", self.mock_gemini), \
             mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"), \
             mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"):  # ---- 3
            items, prompt_count, index_path, manifest_path = collector.collect_all(
                workspace_root=self.ws, target_dir=self.target, include_global=True,
            )

        flat_names = {i.flat_filename for i in items}
        self.assertFalse(any(".env" in name for name in flat_names))
        self.assertIn("decision__my-proj__backlog__decisions__decision-1_-_DB-선정.md", flat_names)
        self.assertIn("ops-sec__my-proj__.gitleaks.toml", flat_names)
        self.assertIn("agent__claude__projects__my-proj__memory__MEMORY.md", flat_names)
        self.assertIn("decision__claude__projects__my-proj__memory__conflict-decisions.md", flat_names)
        self.assertIn("agent__gemini__antigravity-cli__brain__conv-333__scratch__verifier.md", flat_names)

        self.assertEqual(prompt_count, 4)
        timeline_md = (self.target / "prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md").read_text(encoding="utf-8")
        for expected in ("첫 번째 클로드 프롬프트입니다", "트랜스크립트 내부 프롬프트", "백업 트랜스크립트 프롬프트", "안티그래비티 프롬프트 테스트"):
            self.assertIn(expected, timeline_md)
        self.assertIn("my-proj", (self.target / "prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md").read_text(encoding="utf-8"))
        self.assertTrue(index_path.is_file() and manifest_path.is_file())
        self.assertIn("decision-1%20-%20DB-선정.md", index_path.read_text(encoding="utf-8"))
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest_data["extracted_prompt_count"], 4)
        self.assertEqual(manifest_data["total_count"], len(items))


class TestMarkdownAndTargetSafety(unittest.TestCase):
    """마크다운 코드블록 동적 펜스 및 타겟 디렉터리 안전 가드레일 테스트"""

    def test_wraps_nested_code_fence_dynamically(self) -> None:
        prompt_with_code = "아래 코드를 봐줘:\n```c\nint main() { return 0; }\n```"
        wrapped = collector._wrap_markdown_code_block(prompt_with_code, "text")
        self.assertEqual(wrapped[0], "````text")
        self.assertEqual(wrapped[2], "````")

    def test_rejects_dangerous_target_directories(self) -> None:  # ---- 4
        workspace_dir = Path("/tmp/sample-ws/githubs")
        with self.assertRaises(ValueError):
            collector._validate_target_dir(workspace_dir, workspace_dir)
        with self.assertRaises(ValueError):
            collector._validate_target_dir(workspace_dir, workspace_dir.parent)
        with self.assertRaises(ValueError):
            collector._validate_target_dir(workspace_dir, workspace_dir / "inside-ws-target")
        with self.assertRaises(ValueError):
            collector._validate_target_dir(workspace_dir, Path.home())

    def test_normalizes_macos_nfd_hangul_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace_dir = Path(temp_dir)
            nfd_rel = unicodedata.normalize("NFD", "proj/design/3-아키텍처-설계서/05-설계-결정.md")
            target_file = workspace_dir / nfd_rel
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text("# 결정\n", encoding="utf-8")
            self.assertEqual(collector.classify_workspace_file(target_file, workspace_dir), ("decision", "architecture-decision"))

    def test_documentation_tables_match_code_ast(self) -> None:
        src = MODULE_PATH.read_text(encoding="utf-8")
        header_comments = "\n".join(
            line for line in src.splitlines() if line.startswith("#")
        )
        tree = ast.parse(src)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                self.assertIn(
                    node.name,
                    header_comments,
                    f"Function/Class '{node.name}' missing from top-level documentation specification table",
                )
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                self.assertIn(
                    node.target.id,
                    header_comments,
                    f"Constant '{node.target.id}' missing from top-level documentation specification table",
                )


class TestFullCoverageEdgeCasesAndCLI(unittest.TestCase):
    """모든 유틸리티, 분기, 글로벌 스캐너, 프롬프트 정제 예외 처리 및 CLI 진입점 100% 커버리지 테스트"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ws = self.root / "githubs"
        self.target = self.root / "central-docs"
        self.ws.mkdir(parents=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _touch(self, base: Path, rel_path: str, content: str = "sample") -> Path:
        file_path = base / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_security_path_project_and_flatname_edge_cases(self) -> None:
        # .env.staging (SECRET_FILE_NAMES에 없지만 .env. 접두사로 차단되는 케이스)
        self.assertTrue(collector.is_secret_or_blocked(Path("/repo/.env.staging")))

        # should_skip_path: root 외부 경로(ValueError) 및 제외 디렉터리 포함 경로
        outside_skip = Path("/tmp/node_modules/pkg/file.md")
        self.assertTrue(collector.should_skip_path(outside_skip, Path("/completely/other/root")))
        self.assertFalse(collector.should_skip_path(Path("/repo/src/main.py"), Path("/repo")))

        # detect_project_name: 외부 경로, 루트 파일, freeride/sub, coralstay-software-factory/components/comp
        self.assertEqual(collector.detect_project_name(Path("/outside/dir/f.md"), self.ws), "dir")
        self.assertEqual(collector.detect_project_name(self.ws / "README.md", self.ws), "githubs")
        self.assertEqual(collector.detect_project_name(self.ws / "freeride/doctree/a/b.md", self.ws), "freeride/doctree")
        self.assertEqual(
            collector.detect_project_name(self.ws / "coralstay-software-factory/components/agent-orchestrator/README.md", self.ws),
            "coralstay-software-factory/agent-orchestrator",
        )

        # build_flat_filename: global-* scope인데 ~/로 시작하지 않는 상대경로
        flat = collector.build_flat_filename("agent", "global-claude", "CLAUDE.md")
        self.assertEqual(flat, "agent__global-claude__CLAUDE.md")

        # format_size: MB 단위
        self.assertEqual(collector.format_size(500), "500 B")
        self.assertEqual(collector.format_size(2048), "2.0 KB")
        self.assertEqual(collector.format_size(3 * 1024 * 1024), "3.0 MB")

    def test_classifier_all_remaining_branches_and_sibling_workspace(self) -> None:
        # 워크스페이스 외부 경로 -> None
        outside_file = self._touch(self.root, "outside.md")
        self.assertIsNone(collector.classify_workspace_file(outside_file, self.ws))

        # 타 저장소의 동명 테스트 파일은 collector-script 오분류 금지, 실제 REPO_ROOT 자체 스크립트만 허용
        foreign_test = self._touch(self.ws, "proj/test_central_docs_collector.py")
        self.assertIsNone(collector.classify_workspace_file(foreign_test, self.ws))
        real_workspace_root = MODULE_PATH.parent.parent
        self.assertEqual(collector.classify_workspace_file(MODULE_PATH, real_workspace_root), ("ops-sec", "collector-script"))
        self.assertEqual(collector.classify_workspace_file(Path(__file__).resolve(), real_workspace_root), ("ops-sec", "collector-script"))

        # backlog 내 비-MD 비-config 파일 -> None
        b_txt = self._touch(self.ws, "proj/backlog/notes.txt")
        self.assertIsNone(collector.classify_workspace_file(b_txt, self.ws))

        # adr 폴더
        adr_f = self._touch(self.ws, "proj/adr/0001-record.yaml")
        self.assertEqual(collector.classify_workspace_file(adr_f, self.ws), ("decision", "adr"))

        # .claude 하위 skills, settings.json, 기타 제외 파일
        c_skl = self._touch(self.ws, "proj/.claude/skills/s1/SKILL.md")
        c_set = self._touch(self.ws, "proj/.claude/settings.json")
        c_ign = self._touch(self.ws, "proj/.claude/unknown.bin")
        self.assertEqual(collector.classify_workspace_file(c_skl, self.ws), ("skill", "claude-skill"))
        self.assertEqual(collector.classify_workspace_file(c_set, self.ws), ("agent", "claude-setting"))
        self.assertIsNone(collector.classify_workspace_file(c_ign, self.ws))

        # .cursor/rules 및 .gemini 커스터마이징
        a_rul = self._touch(self.ws, "proj/.cursor/rules/r1.md")
        a_cus = self._touch(self.ws, "proj/.gemini/custom.json")
        self.assertEqual(collector.classify_workspace_file(a_rul, self.ws), ("agent", "agent-rule"))
        self.assertEqual(collector.classify_workspace_file(a_cus, self.ws), ("agent", "agent-customization"))

        # design 하위 비허용 확장자(.png), DESIGN_CONFIG_NAMES, .github 하위 기타 파일, 일반 소스코드(.py)
        d_png = self._touch(self.ws, "proj/design/logo.png")
        design_config_file = self._touch(self.ws, "proj/pyproject.toml")
        g_own = self._touch(self.ws, "proj/.github/CODEOWNERS")
        s_py = self._touch(self.ws, "proj/src/app.py")
        self.assertIsNone(collector.classify_workspace_file(d_png, self.ws))
        self.assertEqual(collector.classify_workspace_file(design_config_file, self.ws), ("design", "impl-convention"))
        self.assertIsNone(collector.classify_workspace_file(g_own, self.ws))
        self.assertIsNone(collector.classify_workspace_file(s_py, self.ws))

        # 형제 워크스페이스(github-gardenning) 자동 동반 스캔 검증
        sibling_workspace = self.root / "github-gardenning"
        self._touch(sibling_workspace, "README.md", "# Gardening")
        with mock.patch.object(collector, "DEFAULT_WORKSPACE_DIR", self.ws):
            scanned = collector.scan_workspace(self.ws)
        projects = {item[3] for item in scanned}
        self.assertIn("github-gardenning", projects)

    def test_global_scanners_all_branches(self) -> None:
        # 존재하지 않는 CLAUDE_HOME / GEMINI_HOME / CODEX_HOME / CURSOR_HOME
        with mock.patch.object(collector, "CLAUDE_HOME", self.root / "no-claude"), \
             mock.patch.object(collector, "GEMINI_HOME", self.root / "no-gemini"), \
             mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"), \
             mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"):
            self.assertEqual(collector.scan_global_ai_dirs(), [])

        mock_claude = self.root / ".claude"
        mock_gemini = self.root / ".gemini"
        self._touch(mock_claude, "hooks-logs/standup/2026-10-29.md")
        self._touch(mock_claude, "hooks-logs/pipeline/p1.json", "{}")
        self._touch(mock_claude, "plans/plan-a.md")
        self._touch(mock_claude, "chub-content/claude-code/DOC.md")
        self._touch(mock_claude, "central-docs/project-old-CLAUDE.md")
        self._touch(mock_claude, "skills/my-skill/SKILL.md")
        self._touch(mock_claude, "skills/synced/bkt/scripts/helper.py")
        self._touch(mock_claude, "skills/.env", "SECRET=1")
        self._touch(mock_claude, "hooks/guard.py")
        self._touch(mock_claude, "hooks/test_guard.py")
        self._touch(mock_claude, "hooks/.env", "SECRET=1")

        self._touch(mock_gemini, "config/config.json", "{}")
        self._touch(mock_gemini, "antigravity-cli/settings.json", "{}")
        self._touch(mock_gemini, "antigravity-cli/brain/.hidden/skip.md")
        self._touch(mock_gemini, "antigravity-cli/brain/conv-1/PROMPT_SPEC.md")
        self._touch(mock_gemini, "antigravity-cli/brain/conv-1/PROMPT_SPEC.json", "{}")
        self._touch(mock_gemini, "antigravity-cli/brain/conv-1/ignore.txt")
        self._touch(mock_gemini, "antigravity-cli/skills/s1/SKILL.md")

        with mock.patch.object(collector, "CLAUDE_HOME", mock_claude), \
             mock.patch.object(collector, "GEMINI_HOME", mock_gemini), \
             mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"), \
             mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"):
            global_items = collector.scan_global_ai_dirs()

        subcats = {it[2] for it in global_items}
        self.assertIn("daily-standup-log", subcats)
        self.assertIn("hook-pipeline-log", subcats)
        self.assertIn("claude-plan", subcats)
        self.assertIn("claude-chub-doc", subcats)
        self.assertIn("legacy-project-claude-doc", subcats)
        self.assertIn("global-claude-skill", subcats)
        self.assertIn("global-claude-hook", subcats)
        self.assertIn("antigravity-config", subcats)
        self.assertIn("antigravity-settings", subcats)
        self.assertIn("antigravity-prompt-spec", subcats)
        self.assertIn("antigravity-prompt-meta", subcats)
        self.assertIn("antigravity-skill", subcats)

    def _seed_prompt_edge_cases(self, mock_claude: Path, mock_gemini: Path) -> None:
        proj_jf = self._touch(
            mock_claude, "projects/p1/s1.jsonl",
            "\n".join([
                "NOT_A_JSON_LINE",
                json.dumps({"type": "user", "isMeta": True, "message": {"content": "meta"}}),
                json.dumps({"type": "user", "message": {"content": "   "}}),
                json.dumps({"type": "user", "message": {"content": "[Request interrupted by user]"}}),
                json.dumps({"type": "user", "message": {"content": "[Pasted text #1 +15 lines]"}}),
                json.dumps({"type": "user", "cwd": "/tmp/ephemeral", "message": {"content": "tmp prompt"}}),
                json.dumps({"type": "user", "timestamp": 1700000100, "cwd": "/Users/test/proj", "sessionId": "s1", "message": {"content": "정상 프롬프트"}}),
                json.dumps({"type": "user", "timestamp": 1700000100.5, "cwd": "/Users/test/proj", "sessionId": "s1", "message": {"content": "정상 프롬프트"}}),
            ]),
        )
        self.assertTrue(proj_jf.is_file())
        (mock_claude / "hooks-logs/sessions/dir.jsonl").mkdir(parents=True, exist_ok=True)
        self._touch(
            mock_claude, "hooks-logs/sessions/hs1.jsonl",
            "\n".join([
                "BROKEN_JSON",
                json.dumps({"event": "session_start", "cwd": "/Users/test/hook-proj"}),
                json.dumps({"event": "prompt", "timestamp": 1700000200, "cwd": "/Users/test/hook-proj", "prompt": "훅 세션 프롬프트"}),
            ]),
        )
        self._touch(
            mock_claude, "history.jsonl",
            "\n".join([
                "BROKEN_JSON",
                json.dumps({"display": "앞부분 [Pasted text #1 +20 lines]", "timestamp": 1700000110, "project": "/Users/test/proj", "sessionId": "s1"}),
            ]),
        )
        self._touch(mock_gemini, "antigravity-cli/brain/not_a_dir.txt", "x")
        (mock_gemini / "antigravity-cli/brain/empty-conv").mkdir(parents=True, exist_ok=True)
        self._touch(
            mock_gemini, "antigravity-cli/brain/conv-ws/.system_generated/logs/transcript_full.jsonl",
            "\n".join([
                "BROKEN_JSON",
                json.dumps({"type": "SYSTEM", "content": "Active Workspaces:\n- /Users/test/agy-ws\n"}),
                json.dumps({"type": "USER_INPUT", "created_at": "2026-10-29T06:00:00Z", "content": "안티그래비티 워크스페이스 추론 프롬프트"}),
            ]),
        )
        self._touch(
            mock_gemini, "antigravity-cli/history.jsonl",
            "\n".join([
                "BROKEN_JSON",
                json.dumps({"display": "히스토리 단독 프롬프트", "timestamp": "2026-10-29T07:00:00Z", "workspace": "/Users/test/agy-ws", "conversationId": "conv-hist"}),
            ]),
        )

    def test_timestamp_normalizer_and_prompt_extractor_edge_cases(self) -> None:
        self.assertEqual(collector._parse_timestamp(1e300, fallback_mtime=0.0), ("unknown", 0.0))
        timestamp_str, timestamp_value = collector._parse_timestamp("invalid-iso", fallback_mtime=1700000000.0)
        self.assertEqual(timestamp_value, 1700000000.0)
        self.assertNotEqual(timestamp_str, "unknown")

        self.assertEqual(collector._normalize_project_label(""), "unknown")
        self.assertEqual(collector._normalize_project_label(str(Path.home())), "~")
        self.assertEqual(collector._normalize_project_label(str(Path.home() / "my-ws")), "~/my-ws")
        self.assertEqual(collector._extract_user_text_from_claude_message(None), "")
        self.assertEqual(collector._extract_user_text_from_claude_message({"content": 12345}), "")

        mock_claude = self.root / ".claude_edge"
        mock_gemini = self.root / ".gemini_edge"
        self._seed_prompt_edge_cases(mock_claude, mock_gemini)

        with mock.patch.object(collector, "CLAUDE_HOME", mock_claude), \
             mock.patch.object(collector, "GEMINI_HOME", mock_gemini), \
             mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"), \
             mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"):
            recs = collector.extract_all_prompt_records()

        texts = [r.prompt_text for r in recs]
        self.assertEqual(texts.count("정상 프롬프트"), 1)
        normal_record = next(r for r in recs if r.prompt_text == "정상 프롬프트")
        self.assertEqual(normal_record.session_id, "s1")
        for filtered_out in (
            "meta",
            "[Request interrupted by user]",
            "[Pasted text #1 +15 lines]",
            "tmp prompt",
            "앞부분 [Pasted text #1 +20 lines]",
        ):
            self.assertNotIn(filtered_out, texts)
        self.assertIn("훅 세션 프롬프트", texts)
        self.assertIn("안티그래비티 워크스페이스 추론 프롬프트", texts)
        self.assertIn("히스토리 단독 프롬프트", texts)
        workspace_record = next(r for r in recs if r.prompt_text == "안티그래비티 워크스페이스 추론 프롬프트")
        self.assertEqual(workspace_record.project, "/Users/test/agy-ws")

    def test_cleanup_modes_collisions_and_empty_category_index(self) -> None:
        # 빈 파일(0바이트)은 스킵되어야 함
        self._touch(self.ws, "proj/empty.md", "")
        f1 = self._touch(self.ws, "proj/README.md", "# Readme 1")

        # 1) 이전 MANIFEST.json이 정상 존재할 때 정리 동작
        self.target.mkdir(parents=True, exist_ok=True)
        old_managed = self._touch(self.target, "design__old_file.md", "old")
        (self.target / "MANIFEST.json").write_text(
            json.dumps({"items": [{"flat_filename": "design__old_file.md"}]}),
            encoding="utf-8",
        )
        with mock.patch.object(collector, "CLAUDE_HOME", self.root / "none"), \
             mock.patch.object(collector, "GEMINI_HOME", self.root / "none"):
            first_items, _, _, _ = collector.collect_all(self.ws, self.target, include_global=False, clean_all=False)
        self.assertFalse(old_managed.exists())
        self.assertNotIn("proj/empty.md", {it.display_rel_path for it in first_items})
        self.assertIn("proj/README.md", {it.display_rel_path for it in first_items})

        # 2) MANIFEST.json이 손상되었을 때 접두사 기반 정리 동작
        orphan = self._touch(self.target, "decision__orphan.md", "orphan")
        (self.target / "MANIFEST.json").write_text("CORRUPT_JSON", encoding="utf-8")
        with mock.patch.object(collector, "CLAUDE_HOME", self.root / "none"), \
             mock.patch.object(collector, "GEMINI_HOME", self.root / "none"):
            collector.collect_all(self.ws, self.target, include_global=False, clean_all=False)
        self.assertFalse(orphan.exists())

        # 3) clean_all=True 동작 및 중복/깨진 후보·파일명 충돌 처리
        unmanaged = self._touch(self.target, "custom_note.txt", "custom")
        f2 = self._touch(self.ws, "proj/other.md", "# Other")
        missing_path = self.ws / "proj/missing.md"
        loop_a = self.ws / "proj/loop_a.md"
        loop_b = self.ws / "proj/loop_b.md"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        fake_candidates = [
            (f1, "design", "project-readme", "proj", "workspace", "proj/README.md"),
            (f1, "design", "project-readme", "proj", "workspace", "proj/README.md"),  # 동일 resolved 중복 스킵
            (f2, "design", "project-readme", "proj", "workspace", "proj/README.md"),  # 동일 flat_name 해시 충돌 해소
            (missing_path, "design", "project-readme", "proj", "workspace", "proj/missing.md"),
            (loop_a, "design", "project-readme", "proj", "workspace", "proj/loop_a.md"),  # OSError 유발
        ]
        with mock.patch.object(collector, "scan_workspace", return_value=fake_candidates):
            items, _, _, _ = collector.collect_all(self.ws, self.target, include_global=False, clean_all=True)
        self.assertFalse(unmanaged.exists())
        self.assertEqual(len(items), 2)
        flat_names = [it.flat_filename for it in items]
        self.assertEqual(len(set(flat_names)), 2)
        self.assertIn("design__proj__README.md", flat_names)
        collided = [name for name in flat_names if name != "design__proj__README.md"]
        self.assertEqual(len(collided), 1)
        self.assertRegex(collided[0], r"^design__proj__README__[0-9a-f]{6}\.md$")

    def _assert_run_self_tests_and_cli_main(self) -> None:
        with mock.patch.object(collector.Path, "is_file", return_value=False):
            collector.run_self_tests(verbose=False)
        mock_ok = mock.MagicMock(returncode=0, stdout="OK", stderr="")
        mock_fail = mock.MagicMock(returncode=1, stdout="", stderr="FAIL")
        with mock.patch.object(collector.subprocess, "run", return_value=mock_ok):
            collector.run_self_tests(verbose=False)
            with self.assertRaises(SystemExit) as cm_v:
                collector.run_self_tests(verbose=True)
            self.assertEqual(cm_v.exception.code, 0)
        with mock.patch.object(collector.subprocess, "run", return_value=mock_fail):
            with self.assertRaises(SystemExit) as cm_f:
                collector.run_self_tests(verbose=False)
            self.assertEqual(cm_f.exception.code, 1)

        self._touch(self.ws, "proj/README.md", "# Hello")
        with (
            mock.patch.object(sys, "argv", ["prog", "--test"]),
            mock.patch.object(collector, "run_self_tests", side_effect=SystemExit(0)),
            self.assertRaises(SystemExit),
        ):
            collector.main()
        with mock.patch.object(sys, "argv", ["prog", "-w", str(self.ws), "-t", str(self.target), "-f", "db"]):
            collector.main()
        with mock.patch.object(sys, "argv", ["prog", "-w", str(self.ws), "-t", str(self.target)]), \
             mock.patch.object(collector, "run_self_tests"), \
             mock.patch.object(collector, "CLAUDE_HOME", self.root / "no-claude"), \
             mock.patch.object(collector, "GEMINI_HOME", self.root / "no-gemini"), \
             mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"), \
             mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"):
            collector.main()

    def test_keyword_search_self_tests_and_cli_main(self) -> None:
        err_missing = io.StringIO()
        with contextlib.redirect_stderr(err_missing):
            missing_exit_code = collector.run_keyword_search(self.target, " PostgreSQL ")
        self.assertEqual(missing_exit_code, 1)
        self.assertIn("파일이 없습니다", err_missing.getvalue())

        self.target.mkdir(parents=True, exist_ok=True)
        (self.target / "MANIFEST.json").write_text(
            json.dumps({
                "items": [{
                    "category": "decision", "subcategory": "backlog-decision",
                    "project": "my-proj", "flat_filename": "decision__my-proj__db.md",
                    "source_path": "/repo/my-proj/db.md",
                }]
            }),
            encoding="utf-8",
        )
        db_out = io.StringIO()
        with contextlib.redirect_stdout(db_out):
            db_return_code = collector.run_keyword_search(self.target, "db")
        self.assertEqual(db_return_code, 0)
        self.assertIn("decision__my-proj__db.md", db_out.getvalue())

        dataset_path = self.target / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl"
        lines = ["BROKEN_LINE"] + [
            json.dumps({
                "timestamp_iso": f"2026-10-29 10:00:{i:02d}", "tool": "Claude Code", "project": "~/my-proj",
                "session_id": f"sess-{i}", "source_path": "/path/hist.jsonl",
                "prompt_text": f"검색키워드 프롬프트 {i} " + ("길고긴텍스트" * 30),
            }, ensure_ascii=False)
            for i in range(22)
        ]
        dataset_path.write_text("\n".join(lines), encoding="utf-8")
        kw_out = io.StringIO()
        with contextlib.redirect_stdout(kw_out):
            keyword_return_code = collector.run_keyword_search(self.target, "검색키워드")
        self.assertEqual(keyword_return_code, 0)
        self.assertIn("검색키워드 프롬프트", kw_out.getvalue())
        self._assert_run_self_tests_and_cli_main()

    def _seed_codex_and_cursor_v2_fixtures(self) -> tuple[Path, Path]:
        mock_codex = self.root / ".codex_v2"
        mock_codex.mkdir(parents=True)
        self._touch(mock_codex, "session_index.jsonl", '{"id":"t1","thread_name":"test"}\n')
        self._touch(mock_codex, "skills/my-codex-skill/SKILL.md", "# Codex Skill\n")

        con_s = sqlite3.connect(mock_codex / "state_5.sqlite")
        con_s.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, cwd TEXT NOT NULL)")
        con_s.execute("INSERT INTO threads VALUES (?, ?)", ("t-1", str(Path.home() / "githubs/dev-tools/dev-toolchain")))
        con_s.commit()
        con_s.close()

        con_h = sqlite3.connect(mock_codex / "thread_history_1.sqlite")
        con_h.execute("CREATE TABLE thread_items (thread_id TEXT, created_at_ms INTEGER, item_type TEXT, item_json TEXT)")
        con_h.execute("INSERT INTO thread_items VALUES (?, ?, ?, ?)", ("t-1", 1791774636977, "userMessage", json.dumps({"content": [{"type": "text", "text": "코덱스 실전 프롬프트"}]}, ensure_ascii=False)))
        con_h.execute("INSERT INTO thread_items VALUES (?, ?, ?, ?)", ("t-1", 1791774640000, "userMessage", json.dumps({"content": [{"type": "text", "text": "The following is the Codex agent history added since your last approval assessment."}]})))
        con_h.commit()
        con_h.close()

        con_m = sqlite3.connect(mock_codex / "memories_1.sqlite")
        con_m.execute("CREATE TABLE stage1_outputs (thread_id TEXT, raw_memory TEXT, rollout_summary TEXT, generated_at INTEGER)")
        con_m.execute("INSERT INTO stage1_outputs VALUES (?, ?, ?, ?)", ("t-1", "핵심 기억 내용", "요약", 1791774700))
        con_m.commit()
        con_m.close()

        con_g = sqlite3.connect(mock_codex / "goals_1.sqlite")
        con_g.execute("CREATE TABLE thread_goals (thread_id TEXT, goal_id TEXT, objective TEXT, status TEXT)")
        con_g.execute("INSERT INTO thread_goals VALUES (?, ?, ?, ?)", ("t-1", "g-1", "목표 달성", "active"))
        con_g.commit()
        con_g.close()

        self._touch(
            mock_codex, "sessions/2026/10/12/rollout-t2.jsonl",
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "t-2", "cwd": str(Path.home() / "githubs/upkeep")}}),
                json.dumps({"type": "response_item", "timestamp": "2026-10-12T04:00:00Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "코덱스 롤아웃 프롬프트"}]}}),
                json.dumps({"type": "response_item", "timestamp": "2026-10-12T04:00:01Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "코덱스 어시스턴트 무시"}]}}),
                json.dumps({"type": "response_item", "timestamp": "2026-10-12T04:00:02Z", "payload": {"type": "reasoning", "role": "user", "content": [{"type": "input_text", "text": "코덱스 추론 무시"}]}}),
                json.dumps({"type": "response_item", "timestamp": "2026-10-12T04:00:03Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>skip</environment_context>"}]}}),
            ]),
        )
        mock_cursor = self.root / ".cursor_v2"
        self._touch(mock_cursor, "agents/reviewer.md", "# Cursor Agent\n")
        self._touch(mock_cursor, "skills-cursor/automate/SKILL.md", "# Cursor Skill\n")
        self._touch(mock_cursor, "skills-cursor/canvas/sdk/ignored.d.ts", "export {};\n")
        self._touch(mock_cursor, "projects/my-proj/rules/style.md", "# Cursor Rule\n")
        self._touch(
            mock_cursor, "projects/Users-test-GitByBit/agent-transcripts/c-1/c-1.jsonl",
            json.dumps({"role": "user", "message": {"content": [{"type": "text", "text": "<user_query>\n커서 단축키 알려줘\n</user_query>"}]}}, ensure_ascii=False),
        )
        return mock_codex, mock_cursor

    def _assert_by_repo_and_hierarchy_outputs(self, index_path: Path) -> None:
        self.assertTrue((self.target / "DECISIONS_INDEX.md").is_file())
        decisions_index_text = (self.target / "DECISIONS_INDEX.md").read_text(encoding="utf-8")
        self.assertIn("dev-tools/dev-toolchain", decisions_index_text)
        self.assertIn("coralstay-repo-ownership.md", decisions_index_text)

        dt_dec_dir = self.target / "by-repo" / "dev-tools" / "dev-toolchain" / "01-L1-repo-context" / "decisions"
        self.assertTrue(dt_dec_dir.is_dir())
        dt_dec_names = [entry.name for entry in dt_dec_dir.iterdir()]
        self.assertTrue(any("decision-1" in name for name in dt_dec_names))
        self.assertTrue(any("MEMORY.md" in name for name in dt_dec_names))
        self.assertTrue((self.target / "by-repo" / "dev-tools" / "dev-toolchain" / "03-L3-intent-prompts" / "tasks").is_dir())
        self.assertIn("코덱스 실전 프롬프트", (self.target / "by-repo" / "dev-tools" / "dev-toolchain" / "03-L3-intent-prompts" / "PROMPTS.md").read_text(encoding="utf-8"))
        self.assertIn("코덱스 롤아웃 프롬프트", (self.target / "by-repo" / "upkeep" / "03-L3-intent-prompts" / "PROMPTS.md").read_text(encoding="utf-8"))

        hierarchy_md = (self.target / "PROMPT_HIERARCHY.md").read_text(encoding="utf-8")
        self.assertIn("Chip Huyen", hierarchy_md)
        self.assertIn("2404.13208", hierarchy_md)
        self.assertIn("PASS", (self.target / "COVERAGE_AUDIT.md").read_text(encoding="utf-8"))
        ch_ref = (self.target / "references" / "chip-huyen-ai-engineering.md").read_text(encoding="utf-8")
        self.assertIn("https://github.com/chiphuyen/aie-book", ch_ref)
        self.assertIn("https://huyenchip.com/2025/01/07/agents.html", ch_ref)
        self.assertTrue((self.target / "references" / "prompt-hierarchy-papers.md").is_file())
        self.assertTrue((self.target / "references" / "README.md").is_file())
        self.assertIn("L0 (System / Constitution)", (self.target / "prompt-hierarchy" / "README.md").read_text(encoding="utf-8"))
        for ldir, _, _, _ in collector.HIERARCHY_LAYER_META.values():
            self.assertTrue((self.target / "prompt-hierarchy" / ldir / "LAYER_SPEC.md").is_file())
            self.assertTrue((self.target / "prompt-hierarchy" / ldir / "LAYER_INDEX.md").is_file())
        self.assertTrue(any("coralstay-repo-ownership.md" in f.name for f in (self.target / "prompt-hierarchy" / "00-L0-system-policy" / "files").iterdir()))
        self.assertTrue(any("decision-1" in f.name for f in (self.target / "prompt-hierarchy" / "01-L1-repo-context" / "decisions").iterdir()))
        self.assertTrue(any("SKILL.md" in f.name for f in (self.target / "prompt-hierarchy" / "02-L2-skills-tools" / "files").iterdir()))
        self.assertTrue((self.target / "prompt-hierarchy" / "03-L3-intent-prompts" / "prompts" / "prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md").is_file())
        self.assertTrue((self.target / "prompt-hierarchy" / "03-L3-intent-prompts" / "tasks").is_dir())
        self.assertTrue((self.target / "prompt-hierarchy" / "04-L4-execution-trace" / "logs" / "COVERAGE_AUDIT.md").is_file())
        self.assertEqual(collector.classify_hierarchy_layer("agent", "antigravity-config"), "L0-system-policy")
        codex_mem_md = (self.target / "decision__EXTRACTED__CODEX_MEMORIES_GOALS.md").read_text(encoding="utf-8")
        self.assertIn("핵심 기억 내용", codex_mem_md)
        self.assertIn("목표 달성", codex_mem_md)
        codex_cursor_md = (self.target / "prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md").read_text(encoding="utf-8")
        self.assertIn("커서 단축키 알려줘", codex_cursor_md)
        self.assertNotIn("<user_query>", codex_cursor_md)
        self.assertNotIn("</user_query>", codex_cursor_md)
        self.assertNotIn("코덱스 어시스턴트 무시", codex_cursor_md)
        self.assertNotIn("코덱스 추론 무시", codex_cursor_md)
        self.assertTrue(index_path.is_file())

    def test_codex_cursor_gemini_rules_and_by_repo_decisions_structure(self) -> None:
        self._touch(self.ws, "dev-tools/dev-toolchain/backlog/decisions/decision-1 - 버전정책.md", "# ADR 1\n")
        self._touch(self.ws, "dev-tools/dev-toolchain/backlog/tasks/task-1 - 작업.md", "# Task 1\n")
        self._touch(self.ws, "upkeep/backlog/drafts/draft-1 - 마찰.md", "# Friction 1\n")
        mock_gemini = self.root / ".gemini_v2"
        self._touch(mock_gemini, "config/rules/coralstay-repo-ownership.md", "# 저장소별 담당\n")
        mock_claude = self.root / ".claude_v2"
        self._touch(mock_claude, "projects/-Users-test-githubs-langtoolchain/memory/MEMORY.md", "# 메모리\n")
        self._touch(mock_claude, "plans/plan-v2.md", "# 플랜\n")
        mock_codex, mock_cursor = self._seed_codex_and_cursor_v2_fixtures()

        with mock.patch.object(collector, "CLAUDE_HOME", mock_claude), \
             mock.patch.object(collector, "GEMINI_HOME", mock_gemini), \
             mock.patch.object(collector, "CODEX_HOME", mock_codex), \
             mock.patch.object(collector, "CURSOR_HOME", mock_cursor):
            items, prompt_count, index_path, _ = collector.collect_all(
                workspace_root=self.ws, target_dir=self.target, include_global=True,
            )

        subcats = {i.subcategory for i in items}
        for expected in (
            "antigravity-global-rule", "codex-session-index", "global-codex-skill", "codex-memory-goal",
            "global-cursor-agent", "global-cursor-skill", "cursor-project-rule", "extracted-codex-cursor-prompts",
        ):
            self.assertIn(expected, subcats)
        self.assertEqual(prompt_count, 3)
        self._assert_by_repo_and_hierarchy_outputs(index_path)

    def test_append_only_prompts_git_log_workspace_tsv_and_local_git_snapshot(self) -> None:
        repo_dir = self.ws / "dev-tools" / "dev-toolchain"
        self._touch(repo_dir, "workspace/repos.tsv", "dev-tools/dev-toolchain\tgit@example:dt.git\n")
        self._touch(self.ws, ".github-profile/README.md", "# Profile README\n")
        (self.ws / "README.md").symlink_to(".github-profile/README.md")
        subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(repo_dir), "-c", "commit.gpgsign=false", "-c", "user.name=tester", "-c", "user.email=t@local", "commit", "-m", "feat: manual trace commit"],
            check=True, capture_output=True,
        )

        mock_claude = self.root / ".claude_v3"
        hist_file = self._touch(
            mock_claude, "history.jsonl",
            json.dumps({"display": "사라질 원본 프롬프트 보존 테스트", "timestamp": 1791774636000, "project": str(repo_dir), "sessionId": "s-ttl"}, ensure_ascii=False) + "\n",
        )
        empty_dir = self.root / ".empty_v3"
        empty_dir.mkdir(exist_ok=True)
        with mock.patch.object(collector, "CLAUDE_HOME", mock_claude), \
             mock.patch.object(collector, "GEMINI_HOME", empty_dir), \
             mock.patch.object(collector, "CODEX_HOME", empty_dir), \
             mock.patch.object(collector, "CURSOR_HOME", empty_dir):
            items1, pcount1, _, _ = collector.collect_all(workspace_root=self.ws, target_dir=self.target, include_global=True, git_snapshot=True)

        self.assertEqual(pcount1, 1)
        self.assertTrue(any(i.subcategory == "workspace-manifest" for i in items1))
        self.assertTrue(any(i.project == ".github-profile" for i in items1))
        self.assertIn("feat: manual trace commit", (self.target / "by-repo" / "dev-tools" / "dev-toolchain" / "04-L4-execution-trace" / "GIT_LOG.md").read_text(encoding="utf-8"))
        self.assertTrue((self.target / ".git").is_dir())

        custom_ref = self.target / "references" / "my-custom-paper-note.md"
        custom_ref.write_text("# My Custom Note\n", encoding="utf-8")
        hist_file.unlink()
        with mock.patch.object(collector, "CLAUDE_HOME", mock_claude), \
             mock.patch.object(collector, "GEMINI_HOME", empty_dir), \
             mock.patch.object(collector, "CODEX_HOME", empty_dir), \
             mock.patch.object(collector, "CURSOR_HOME", empty_dir):
            _, pcount2, _, manifest_path = collector.collect_all(workspace_root=self.ws, target_dir=self.target, include_global=True, git_snapshot=True)

        self.assertEqual(pcount2, 1)
        mdata = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(mdata["preserved_prompt_count"], 1)
        self.assertEqual(mdata["audit_warnings"], [])
        self.assertTrue((self.target / ".git").is_dir() and custom_ref.is_file())
        self.assertIn("my-custom-paper-note.md", (self.target / "references" / "README.md").read_text(encoding="utf-8"))

    def _assert_launchd_cli_routing(self) -> None:
        with (
            mock.patch.object(sys, "argv", ["prog", "--install-launchd", "--launchd-interval", "7200", "--git-push"]),
            mock.patch.object(collector, "install_launchd_agent") as m_inst,
        ):
            collector.main()
            m_inst.assert_called_once_with(interval_seconds=7200, git_push=True, notify=False)
        with (
            mock.patch.object(sys, "argv", ["prog", "--uninstall-launchd"]),
            mock.patch.object(collector, "uninstall_launchd_agent") as m_uninst,
        ):
            collector.main()
            m_uninst.assert_called_once()
        with (
            mock.patch.object(sys, "argv", ["prog", "--launchd-status"]),
            mock.patch.object(collector, "print_launchd_status", return_value=0),
            self.assertRaises(SystemExit) as status_exit,
        ):
            collector.main()
        self.assertEqual(status_exit.exception.code, 0)

    def test_launchd_management_and_git_push(self) -> None:
        mock_agents_dir = self.root / "LaunchAgents"
        mock_logs_dir = self.root / "Logs"
        mock_ok = mock.MagicMock(returncode=0, stdout="state = waiting\nruns = 3\nlast exit code = 0\n", stderr="")

        with mock.patch.object(collector.sys, "platform", "darwin"), self.assertRaises(ValueError):
            collector.install_launchd_agent(interval_seconds=30)

        with (
            mock.patch.object(collector.sys, "platform", "darwin"),
            mock.patch.object(collector, "LAUNCH_AGENTS_DIR", mock_agents_dir),
            mock.patch.object(collector, "LAUNCHD_LOGS_DIR", mock_logs_dir),
            mock.patch.object(collector.subprocess, "run", return_value=mock_ok) as m_run,
        ):
            plist_path = collector.install_launchd_agent(interval_seconds=3600, git_push=True)
            self.assertTrue(plist_path.is_file())
            with plist_path.open("rb") as plist_file:
                pdata = plistlib.load(plist_file)
            self.assertEqual(pdata["Label"], collector.LAUNCHD_LABEL)
            self.assertEqual(pdata["StartInterval"], 3600)
            self.assertIn("--git-snapshot", pdata["ProgramArguments"])
            self.assertNotIn("--notify", pdata["ProgramArguments"])
            self.assertIn("--git-push", pdata["ProgramArguments"])
            self.assertTrue(any("bootstrap" in c.args[0] for c in m_run.call_args_list))

            plist_notify = collector.install_launchd_agent(interval_seconds=3600, git_push=False, notify=True)
            with plist_notify.open("rb") as notify_file:
                self.assertIn("--notify", plistlib.load(notify_file)["ProgramArguments"])

            (mock_logs_dir / "central-docs.log").write_text("line1\nline2\n", encoding="utf-8")
            (mock_logs_dir / "central-docs.err.log").write_text("", encoding="utf-8")
            self.assertEqual(collector.print_launchd_status(), 0)
            self.assertTrue(collector.uninstall_launchd_agent())
            self.assertFalse(plist_path.exists())
            self.assertFalse(collector.uninstall_launchd_agent())
            self.assertEqual(collector.print_launchd_status(), 1)

        snap_dir = self.root / "snap_repo"
        snap_dir.mkdir(parents=True)
        (snap_dir / "INDEX.md").write_text("# Index v1\n", encoding="utf-8")
        self.assertTrue(collector.commit_local_git_snapshot(snap_dir, 1, 0, 0, push_remote=True))
        bare_remote = self.root / "central-docs-remote.git"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_remote)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(snap_dir), "remote", "add", "origin", str(bare_remote)], check=True, capture_output=True)
        (snap_dir / "INDEX.md").write_text("# Index v2\n", encoding="utf-8")
        self.assertTrue(collector.commit_local_git_snapshot(snap_dir, 1, 0, 0, push_remote=True))
        revision_check = subprocess.run(["git", "--git-dir", str(bare_remote), "rev-parse", "--verify", "refs/heads/main"], check=False, capture_output=True, text=True)
        self.assertEqual(revision_check.returncode, 0)
        self._assert_launchd_cli_routing()

    def _assert_redacted_text_tokens(self, cleaned: str, fake_email: str) -> None:
        for token in (
            "[제3자_인물]", "[타겟_기업]", "[REDACTED_PHONE]", "[REDACTED_RRN]", "[REDACTED_EMAIL]",
            "noreply@users.noreply.github.com", "[REDACTED_CERT_NO]", "[PRIVATE_IP]", "[REDACTED_MAC]",
            "10.0.0.0/16", "[REDACTED_GDRIVE_URL]", "[REDACTED_API_KEY]", "[REDACTED_KEY]", "[감정표현_정제]",
        ):
            self.assertIn(token, cleaned)
        self.assertNotIn("홍길동선임", cleaned)
        self.assertNotIn(fake_email, cleaned)

    def test_public_redaction_and_legal_privacy_filters(self) -> None:
        self.assertTrue(collector.is_secret_or_blocked(Path("/gemini/brain/cbfbdc01/books_overview_and_tocs.md")))
        self.assertTrue(collector.is_secret_or_blocked(Path("/gemini/brain/771eb024/scratch/subagent_outputs/Agent01.md")))
        self.assertTrue(collector.is_secret_or_blocked(Path("/gemini/brain/conv-1/scratch/audit_temp.json")))
        self.assertTrue(collector.is_secret_or_blocked(Path("/Users/u/.config/coralstay/central-docs-redaction.json")))

        config_file = self.root / "redaction.json"
        config_file.write_text(
            json.dumps({
                "rules": [
                    {"category": "THIRD_PARTY_NAME", "terms": ["홍길동선임"], "replacement": "[제3자_인물]"},
                    {"category": "TARGET_COMPANY", "terms": ["가상타겟주식회사"], "replacement": "[타겟_기업]"},
                ]
            }, ensure_ascii=False),
            encoding="utf-8",
        )
        rules = collector.load_custom_redaction_rules(config_file)
        stats: dict[str, int] = {}
        fake_phone, fake_phone_2 = "010-" + "9876-5432", "010-" + "1111-2222"
        fake_rrn, fake_email = "950101-" + "1234567", "mypersonal" + "@" + "gmail.com"
        fake_gdrive = "https://drive." + "google.com/file/d/1aBcDeFgHiJkLmNoPqRsTuVwXyZ/view?usp=drivesdk"
        fake_akia, fake_mac = "AKIA" + "IOSFODNN7EXAMPLE", "4a:8b:" + "97:99:1c:20"
        dirty_sample = (
            f"담당 홍길동선임, 지원처 가상타겟주식회사, 연락처 {fake_phone}, 주민번호 {fake_rrn}, "
            f"개인메일 {fake_email}, 공개메일 noreply@users.noreply.github.com, "
            f"증명서 0317-742-1234-567, ADsP-041099, 사설망 192.168.64.12 (단 CIDR 10.0.0.0/16 유지), "
            f"MAC {fake_mac}, 링크 {fake_gdrive}, 키 {fake_akia} 및 SonarCloud key=AaBvdINs0XoH5EiaFqIG, 표현 \uc528\ubc1c 버그 수정"
        )
        cleaned = collector.sanitize_public_text(dirty_sample, custom_rules=rules, stats=stats)
        self._assert_redacted_text_tokens(cleaned, fake_email)

        cat_md = self._touch(self.ws, "freeride/doctree/docs/VERIFIED_LIBRARY_CATALOG.md", f"# Verified Catalog\n- 연락처 {fake_phone_2}\n")
        self.assertTrue(cat_md.is_file())
        jsonl_src = self._touch(self.root, "raw_hist.jsonl", json.dumps({"display": f"홍길동선임 {fake_email}", "n": 1}, ensure_ascii=False) + "\n")
        jsonl_dst = self.root / "clean_hist.jsonl"
        collector.sanitize_collected_file(jsonl_src, jsonl_dst, custom_rules=rules, stats=stats)
        self.assertEqual(json.loads(jsonl_dst.read_text(encoding="utf-8").strip())["display"], "[제3자_인물] [REDACTED_EMAIL]")

        with (
            mock.patch.dict(os.environ, {"CENTRAL_DOCS_REDACTION_FILE": str(config_file)}),
            mock.patch.object(collector, "CLAUDE_HOME", self.root / "no-c"),
            mock.patch.object(collector, "GEMINI_HOME", self.root / "no-g"),
            mock.patch.object(collector, "CODEX_HOME", self.root / "no-x"),
            mock.patch.object(collector, "CURSOR_HOME", self.root / "no-u"),
        ):
            collector.collect_all(self.ws, self.target, include_global=False, sanitize=True)
        self.assertTrue((self.target / "README.md").is_file() and (self.target / "LICENSE").is_file())
        ref_catalog_path = self.target / "references" / "verified-library-catalog.md"
        self.assertTrue(ref_catalog_path.is_file())
        ref_catalog_txt = ref_catalog_path.read_text(encoding="utf-8")
        self.assertIn("[REDACTED_PHONE]", ref_catalog_txt)
        self.assertNotIn(fake_phone_2, ref_catalog_txt)
        self.assertIn("[REDACTED_PHONE]", (self.target / "design__freeride__doctree__docs__VERIFIED_LIBRARY_CATALOG.md").read_text(encoding="utf-8"))

    def test_public_prompts_showcase_chunks_and_jsonl(self) -> None:
        """prompts/ 쇼케이스가 400KB 제한 이하로 자동 분할되고 JSONL 4종과 상대 링크를 정확히 생성하는지 검증"""
        records = [
            collector.PromptRecord("2026-09-01 10:00:00", 1788224400.0, "Claude Code", "project-transcript", "dev-tools/central-docs-collector", "claude-sess-1", "~/.claude/projects/a.jsonl", "첫 번째 클로드 프롬프트 " + ("A" * 3000)),
            collector.PromptRecord("2026-09-02 11:00:00", 1788314400.0, "Claude Code", "project-transcript", "dev-tools/central-docs-collector", "claude-sess-2", "~/.claude/projects/b.jsonl", "두 번째 클로드 프롬프트 " + ("B" * 3000)),
            collector.PromptRecord("2026-10-15 09:30:00", 1792024200.0, "Antigravity CLI", "brain-transcript", "githubs", "agy-sess-1", "~/.gemini/antigravity-cli/brain/1/transcript.jsonl", "안티그래비티 프롬프트 본문\n```python\nprint(1)\n```"),
            collector.PromptRecord("2026-11-03 14:00:00", 1793682000.0, "Codex", "codex-session", "githubs", "codex-sess-1", "~/.codex/sessions/c.jsonl", "코덱스 보조 프롬프트"),
        ]
        readme_path = collector.write_public_prompts_showcase(self.target, records, max_md_bytes=7 * 1024)
        self.assertTrue(readme_path.is_file())
        readme_txt = readme_path.read_text(encoding="utf-8")
        self.assertNotIn("file://", readme_txt)
        for rel_link in ("./claude/2026-09-part1.md", "./claude/2026-09-part2.md", "./antigravity/2026-10.md", "./other/2026-11.md"):
            self.assertIn(rel_link, readme_txt)
        self.assertIn("[다음 파트 →](./2026-09-part2.md)", (self.target / "prompts" / "claude" / "2026-09-part1.md").read_text(encoding="utf-8"))
        self.assertIn("[← 이전 파트](./2026-09-part1.md)", (self.target / "prompts" / "claude" / "2026-09-part2.md").read_text(encoding="utf-8"))
        self.assertIn("../data/all-tools.jsonl", (self.target / "prompts" / "other" / "2026-11.md").read_text(encoding="utf-8"))
        data_dir = self.target / "prompts" / "data"
        self.assertEqual(len((data_dir / "claude-and-antigravity.jsonl").read_text(encoding="utf-8").splitlines()), 3)
        self.assertEqual(len((data_dir / "claude.jsonl").read_text(encoding="utf-8").splitlines()), 2)
        self.assertEqual(len((data_dir / "antigravity.jsonl").read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(len((data_dir / "all-tools.jsonl").read_text(encoding="utf-8").splitlines()), 4)

    def _seed_l4_trajectory_fixtures(self, mock_gemini: Path, mock_claude: Path, fake_api: str, fake_phone: str) -> tuple[Path, Path]:
        self._touch(
            mock_gemini, "antigravity-cli/history.jsonl",
            json.dumps({"conversationId": "acb4a18e-1111-2222-3333-444444444444", "workspace": str(Path.home() / "githubs/dev-tools/ebpf-wire-to-code-tracer"), "timestamp": "2026-12-10T05:00:00Z", "display": "검증해봐"}, ensure_ascii=False) + "\n",
        )
        agy_tf = self._touch(
            mock_gemini, "antigravity-cli/brain/acb4a18e-1111-2222-3333-444444444444/.system_generated/logs/transcript_full.jsonl",
            "\n".join([
                json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": "2026-12-10T05:00:00Z", "content": "<USER_REQUEST>\n커널 훅 검증 프롬프트 만들어줘\n</USER_REQUEST>"}, ensure_ascii=False),
                json.dumps({
                    "step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "created_at": "2026-12-10T05:00:02Z",
                    "content": f"구현 세션용 프롬프트 초안:\n- RingBuf 동적 축소 검증 (연락처 {fake_phone})",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "make test && ./krayctl status", "toolSummary": "Run kernel tests", "BypassSandbox": True}},
                        {"name": "read_file", "args": {"Path": "/repo/big.c", "StartLine": 1, "EndLine": 500}},
                        {"name": "write_file", "args": {"Path": "/repo/out.py", "Content": "print(1)\n" * 100, "Overwrite": True}},
                    ],
                }, ensure_ascii=False),
                json.dumps({"step_index": 2, "source": "MODEL", "type": "GENERIC", "created_at": "2026-12-10T05:00:05Z", "content": f"Command exited with code 0.\nKEY={fake_api}\n" + ("LOG_LINE\n" * 200) + "ALL_PASSED_TAIL"}, ensure_ascii=False),
                json.dumps({"step_index": 3, "source": "MODEL", "type": "GENERIC", "created_at": "2026-12-10T05:00:06Z", "content": "INT_SOURCE_CODE_LINE\n" * 500}, ensure_ascii=False),
                json.dumps({"step_index": 4, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "created_at": "2026-12-10T05:00:10Z", "content": "Task finished with result: 24/24 PASSED"}, ensure_ascii=False),
                json.dumps({"step_index": 5, "source": "SYSTEM", "type": "USER_INPUT", "created_at": "2026-12-10T05:00:11Z", "content": "<CONTEXT_SUMMARY>internal compaction summary</CONTEXT_SUMMARY>"}, ensure_ascii=False),
            ]),
        )
        self._touch(mock_gemini, "antigravity-cli/brain/subagent-9999/.system_generated/logs/transcript_full.jsonl", json.dumps({"step_index": 0, "source": "MODEL", "type": "USER_INPUT", "content": "You are Auditor 1"}))
        self._touch(mock_gemini, "antigravity-cli/brain/cbfbdc01-blocked/.system_generated/logs/transcript_full.jsonl", json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nblocked\n</USER_REQUEST>"}))
        claude_jf = self._touch(
            mock_claude, "projects/p-ebpf/claude-sess-1.jsonl",
            "\n".join([
                json.dumps({"type": "user", "isMeta": True, "sessionId": "claude-sess-1", "cwd": str(Path.home() / "githubs/dev-tools/ebpf-wire-to-code-tracer"), "timestamp": "2026-12-10T05:59:00Z", "message": {"content": "메타 시스템 지시 무시"}}, ensure_ascii=False),
                json.dumps({"type": "user", "sessionId": "claude-sess-1", "cwd": str(Path.home() / "githubs/dev-tools/ebpf-wire-to-code-tracer"), "timestamp": "2026-12-10T06:00:00Z", "message": {"content": "BPF 링버퍼 패치해줘"}}, ensure_ascii=False),
                json.dumps({"type": "assistant", "sessionId": "claude-sess-1", "timestamp": "2026-12-10T06:00:03Z", "message": {"content": [{"type": "text", "text": "링버퍼 패치를 적용하고 테스트하겠습니다."}, {"type": "tool_use", "id": "tu-1", "name": "Bash", "input": {"command": "pytest -q", "description": "Run tests"}}]}}, ensure_ascii=False),
                json.dumps({"type": "user", "sessionId": "claude-sess-1", "timestamp": "2026-12-10T06:00:05Z", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu-1", "content": "10 passed in 0.5s"}]}}, ensure_ascii=False),
            ]),
        )
        self._touch(mock_claude, "projects/p-ebpf/subagents/normal-sub.jsonl", json.dumps({"type": "user", "sessionId": "normal-sub", "message": {"content": "skip subagents dir"}}))
        self._touch(mock_claude, "projects/p-ebpf/agent-root.jsonl", json.dumps({"type": "user", "sessionId": "agent-root", "message": {"content": "skip agent prefix"}}))
        return agy_tf, claude_jf

    def _assert_l4_trajectory_split_and_append_only(self, mock_claude: Path, mock_gemini: Path, agy_tf: Path, claude_jf: Path) -> None:
        output_buffer = io.StringIO()
        with contextlib.redirect_stdout(output_buffer):
            collector.run_keyword_search(self.target, "구현 세션용 프롬프트")
        self.assertIn("세션 응답·생성 프롬프트·실행 기록 검색 (L4)", output_buffer.getvalue())
        self.assertIn("구현 세션용 프롬프트 초안", output_buffer.getvalue())

        agy_tf.unlink()
        claude_jf.unlink()
        with (
            mock.patch.object(collector, "CLAUDE_HOME", mock_claude),
            mock.patch.object(collector, "GEMINI_HOME", mock_gemini),
            mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"),
            mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"),
        ):
            collector.collect_all(self.ws, self.target, include_global=True, sanitize=True)
        self.assertEqual(json.loads((self.target / "MANIFEST.json").read_text(encoding="utf-8"))["trajectory_session_count"], 2)

        loaded = collector.load_existing_trajectory_events(self.target / "trajectories" / "data")
        loaded["acb4a18e-1111-2222-3333-444444444444"].append(
            collector.TrajectoryEvent(
                session_id="acb4a18e-1111-2222-3333-444444444444", step_index=99,
                timestamp_iso="2026-12-10 14:10:00", sort_ts=1796879400.0, tool="Antigravity CLI",
                project="~/githubs/dev-tools/ebpf-wire-to-code-tracer", role="assistant", tool_name="",
                content="대형 리포트 본문\n" + ("R" * 5000), source_path="~/.gemini/antigravity-cli/brain/acb4a18e/transcript_full.jsonl",
            )
        )
        split_target = self.root / "split-target"
        collector.write_session_trajectory_archives(split_target, loaded, known_repos={"dev-tools/ebpf-wire-to-code-tracer"}, max_md_bytes=6 * 1024)
        p1 = split_target / "trajectories/sessions/antigravity/2026-12-10_acb4a18e-part1.md"
        p2 = split_target / "trajectories/sessions/antigravity/2026-12-10_acb4a18e-part2.md"
        self.assertTrue(p1.is_file() and p2.is_file())
        self.assertIn("[다음 파트 →]", p1.read_text(encoding="utf-8"))
        self.assertIn("[← 이전 파트]", p2.read_text(encoding="utf-8"))

    def test_l4_session_trajectories_extraction_redaction_append_only_and_search(self) -> None:
        """L4 세션 실행 궤적(유저 입력·에이전트 응답/생성 프롬프트·도구 실행) 추출·정화·Append-only·분할·검색 검증"""
        self._touch(self.ws, "dev-tools/ebpf-wire-to-code-tracer/README.md", "# eBPF Tracer\n")
        mock_gemini, mock_claude = self.root / ".gemini_traj", self.root / ".claude_traj"
        fake_api, fake_phone = "AKIA" + "IOSFODNN7EXAMPLE", "010-" + "2222-3333"
        agy_tf, claude_jf = self._seed_l4_trajectory_fixtures(mock_gemini, mock_claude, fake_api, fake_phone)

        with (
            mock.patch.object(collector, "CLAUDE_HOME", mock_claude),
            mock.patch.object(collector, "GEMINI_HOME", mock_gemini),
            mock.patch.object(collector, "CODEX_HOME", self.root / "no-codex"),
            mock.patch.object(collector, "CURSOR_HOME", self.root / "no-cursor"),
        ):
            collector.collect_all(self.ws, self.target, include_global=True, sanitize=True)

        readme_txt = (self.target / "trajectories" / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("file://", readme_txt)
        self.assertIn("acb4a18e", readme_txt)
        self.assertIn("claude-s", readme_txt)
        self.assertNotIn("subagent-9999", readme_txt)
        self.assertNotIn("cbfbdc01", readme_txt)
        self.assertNotIn("normal-sub", readme_txt)
        self.assertNotIn("agent-root", readme_txt)

        claude_data_path = self.target / "trajectories" / "data" / "claude-sess-1.jsonl"
        claude_events = [json.loads(line) for line in claude_data_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual([event["role"] for event in claude_events], ["user", "assistant", "tool_call", "tool_result"])
        self.assertEqual(claude_events[0]["content"], "BPF 링버퍼 패치해줘")
        self.assertIn("링버퍼 패치를 적용하고 테스트하겠습니다.", claude_events[1]["content"])
        self.assertIn("pytest -q", claude_events[2]["content"])
        self.assertEqual(claude_events[3]["content"], "10 passed in 0.5s")
        self.assertNotIn("메타 시스템 지시 무시", claude_data_path.read_text(encoding="utf-8"))
        claude_md_files = list((self.target / "trajectories" / "sessions" / "claude").glob("*claude-s*.md"))
        self.assertEqual(len(claude_md_files), 1)
        claude_md_txt = claude_md_files[0].read_text(encoding="utf-8")
        for expected in ("BPF 링버퍼 패치해줘", "링버퍼 패치를 적용하고 테스트하겠습니다.", "10 passed in 0.5s"):
            self.assertIn(expected, claude_md_txt)

        agy_txt = (self.target / "trajectories" / "data" / "acb4a18e-1111-2222-3333-444444444444.jsonl").read_text(encoding="utf-8")
        for expected in ("구현 세션용 프롬프트 초안", "[REDACTED_PHONE]", "[REDACTED_API_KEY]", "ALL_PASSED_TAIL", "read_file 본문 생략"):
            self.assertIn(expected, agy_txt)
        for forbidden in (fake_phone, fake_api, "INT_SOURCE_CODE_LINE", "internal compaction summary"):
            self.assertNotIn(forbidden, agy_txt)

        self.assertTrue((self.target / "by-repo/dev-tools/ebpf-wire-to-code-tracer/04-L4-execution-trace/SESSIONS.md").is_file())
        manifest = json.loads((self.target / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["trajectory_session_count"], 2)
        self.assertGreaterEqual(manifest["trajectory_event_count"], 8)
        self._assert_l4_trajectory_split_and_append_only(mock_claude, mock_gemini, agy_tf, claude_jf)


class TestIdempotencyDeterminismAndEdgeRegressions(unittest.TestCase):
    """2회 연속 실행 바이트 멱등성, 탐색 순서 독립 결정성 및 경계 회귀 테스트"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ws = self.root / "githubs"
        self.target = self.root / "central-docs"
        self.ws.mkdir(parents=True)

    def tearDown(self) -> None:
        # 읽기 전용 테스트 파일이 남아 있어도 TemporaryDirectory 정리가 실패하지 않도록 권한 복구
        for p in self.root.rglob("*"):
            if not p.is_symlink():
                with contextlib.suppress(OSError):
                    p.chmod(0o755 if p.is_dir() else 0o644)
        self.tmp.cleanup()

    def _touch(self, base: Path, rel_path: str, content: str = "sample") -> Path:
        file_path = base / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    @staticmethod
    def _snapshot_tree(root: Path) -> tuple[dict[str, bytes], dict[str, int]]:
        data: dict[str, bytes] = {}
        mtimes: dict[str, int] = {}
        for entry_path in sorted(root.rglob("*")):
            if ".git" in entry_path.parts:
                continue
            if entry_path.is_file():
                rel = entry_path.relative_to(root).as_posix()
                data[rel] = entry_path.read_bytes()
                mtimes[rel] = entry_path.stat().st_mtime_ns
        return data, mtimes

    def _seed_idempotency_workspace_and_global(self) -> tuple[Path, Path, Path, Path]:
        dec_f = self._touch(self.ws, "proj-a/backlog/decisions/decision-1 - 멱등성 검증.md", "# ADR 1\n")
        self._touch(self.ws, "proj-a/" + unicodedata.normalize("NFD", "설계-결정.md"), "# NFD 한글 설계 결정\n")
        ro_file = self._touch(self.ws, "proj-a/README.md", "# Read-Only Proj A\n")
        ro_file.chmod(0o444)
        self._touch(self.ws, "proj-a/README.md.bak", "quarantined bak file\n")
        self._touch(self.ws, "proj-a/old.bak/README.md", "quarantined bak dir\n")
        self._touch(self.ws, "proj-a/empty.md", "")
        (self.ws / "proj-a/broken-link.md").symlink_to("/nonexistent/central-docs/nowhere.md")
        loop_a, loop_b = self.ws / "proj-a/loop-a.md", self.ws / "proj-a/loop-b.md"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)

        mock_claude, mock_gemini, empty = self.root / ".claude_idem", self.root / ".gemini_idem", self.root / ".empty_idem"
        empty.mkdir()
        fake_phone = "010-" + "5555-6666"
        self._touch(
            mock_claude, "history.jsonl",
            json.dumps({"display": f"연락처 {fake_phone} 정화 멱등성 확인", "timestamp": 1791000000000, "project": str(self.ws / "proj-a"), "sessionId": "sess-idem-1"}, ensure_ascii=False) + "\n",
        )
        self._touch(
            mock_gemini, "antigravity-cli/history.jsonl",
            json.dumps({"conversationId": "conv-idem-1", "workspace": str(self.ws / "proj-a"), "timestamp": "2026-12-10T09:00:00Z", "display": f"궤적 {fake_phone} 점검"}, ensure_ascii=False) + "\n",
        )
        self._touch(
            mock_gemini, "antigravity-cli/brain/conv-idem-1/.system_generated/logs/transcript_full.jsonl",
            "\n".join([
                json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": "2026-12-10T09:00:00Z", "content": f"<USER_REQUEST>\n궤적 {fake_phone} 점검\n</USER_REQUEST>"}, ensure_ascii=False),
                json.dumps({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "created_at": "2026-12-10T09:00:02Z", "content": f"점검 완료: {fake_phone}"}, ensure_ascii=False),
            ]),
        )
        return dec_f, mock_claude, mock_gemini, empty

    def test_collect_all_byte_idempotency_and_zero_churn_on_rerun(self) -> None:
        dec_f, mock_claude, mock_gemini, empty = self._seed_idempotency_workspace_and_global()
        t1 = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
        t2 = t1 + timedelta(minutes=3, seconds=17)

        class _FixedDateTime(datetime):
            current = t1

            @classmethod
            def now(cls, tz=None):
                return cls.current if tz is None else cls.current.astimezone(tz)

        with (
            mock.patch.object(collector, "CLAUDE_HOME", mock_claude),
            mock.patch.object(collector, "GEMINI_HOME", mock_gemini),
            mock.patch.object(collector, "CODEX_HOME", empty),
            mock.patch.object(collector, "CURSOR_HOME", empty),
            mock.patch.object(collector, "datetime", _FixedDateTime),
        ):
            items1, p1, _, manifest_path = collector.collect_all(self.ws, self.target, include_global=True, git_snapshot=True, sanitize=True)
            snap1, mtime1 = self._snapshot_tree(self.target)
            _FixedDateTime.current = t2
            items2, p2, _, _ = collector.collect_all(self.ws, self.target, include_global=True, git_snapshot=True, sanitize=True)
            snap2, mtime2 = self._snapshot_tree(self.target)

            self.assertEqual(snap1, snap2)
            self.assertEqual(mtime1, mtime2)
            self.assertEqual((len(items1), p1, p2), (len(items2), 2, 2))
            mdata = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(mdata["audit_warnings"], [])
            self.assertEqual(mdata["preserved_prompt_count"], 0)
            self.assertFalse(any(".bak" in rel or ".cdc_tmp_" in rel for rel in snap2))
            self.assertEqual(subprocess.run(["git", "-C", str(self.target), "rev-list", "--count", "HEAD"], capture_output=True, text=True, check=True).stdout.strip(), "1")

            dec_f.write_text("# ADR 1 (개정)\n", encoding="utf-8")
            _FixedDateTime.current = t2 + timedelta(minutes=1)
            collector.collect_all(self.ws, self.target, include_global=True, git_snapshot=True, sanitize=True)
            self.assertEqual(subprocess.run(["git", "-C", str(self.target), "rev-list", "--count", "HEAD"], capture_output=True, text=True, check=True).stdout.strip(), "2")

            dec_f.unlink()
            _FixedDateTime.current = t2 + timedelta(minutes=2)
            collector.collect_all(self.ws, self.target, include_global=True, git_snapshot=False, sanitize=True)
            snap4, _ = self._snapshot_tree(self.target)
            self.assertFalse(any("decision-1_-_멱등성_검증.md" in rel for rel in snap4))

    def test_sanitized_prompt_dedup_on_rerun_and_blocked_sources(self) -> None:
        self._touch(self.ws, "proj/README.md", "# Proj\n")
        mock_claude = self.root / ".claude_dedup"
        mock_gemini = self.root / ".gemini_dedup"
        empty = self.root / ".empty_dedup"
        empty.mkdir()

        fake_api = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_email = "privateuser" + "@" + "gmail.com"
        self._touch(
            mock_claude,
            "history.jsonl",
            json.dumps(
                {
                    "display": f"키 {fake_api} 메일 {fake_email} 확인해줘",
                    "timestamp": 1791100000000,
                    "project": str(self.ws / "proj"),
                    "sessionId": "s-dedup",
                },
                ensure_ascii=False,
            )
            + "\n",
        )
        # .bak 스탠드업 및 차단된 브레인 경로(cbfbdc01-*)는 프롬프트·글로벌 스캔 모두에서 제외되어야 함
        self._touch(mock_claude, "hooks-logs/standup/2026-12-10.bak.md", "# backup standup\n")
        self._touch(mock_claude, "projects/proj/secret.bak.jsonl", json.dumps({"type": "user", "message": {"content": "백업 유출 금지"}}) + "\n")
        self._touch(
            mock_gemini,
            "antigravity-cli/brain/cbfbdc01-blocked/.system_generated/logs/transcript.jsonl",
            json.dumps({"type": "USER_INPUT", "content": "<USER_REQUEST>\n차단 브레인 프롬프트\n</USER_REQUEST>"}) + "\n",
        )

        with (
            mock.patch.object(collector, "CLAUDE_HOME", mock_claude),
            mock.patch.object(collector, "GEMINI_HOME", mock_gemini),
            mock.patch.object(collector, "CODEX_HOME", empty),
            mock.patch.object(collector, "CURSOR_HOME", empty),
        ):
            items1, c1, _, _ = collector.collect_all(self.ws, self.target, include_global=True, sanitize=True)
            _, c2, _, _ = collector.collect_all(self.ws, self.target, include_global=True, sanitize=True)
            _, c3, _, _ = collector.collect_all(self.ws, self.target, include_global=True, sanitize=True)

        self.assertEqual((c1, c2, c3), (1, 1, 1))
        self.assertFalse(any(".bak" in it.flat_filename for it in items1))
        ds_lines = (self.target / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(ds_lines), 1)
        self.assertNotIn("백업 유출 금지", ds_lines[0])
        self.assertNotIn("차단 브레인 프롬프트", ds_lines[0])
        self.assertIn("[REDACTED_API_KEY]", ds_lines[0])
        self.assertIn("[REDACTED_EMAIL]", ds_lines[0])

    def test_determinism_independent_of_os_walk_order(self) -> None:
        # 공백/언더스코어 충돌 쌍을 포함한 중첩 트리 구성
        self._touch(self.ws, "alpha/docs/my note.md", "# Space version\n")
        self._touch(self.ws, "alpha/docs/my_note.md", "# Underscore version\n")
        self._touch(self.ws, "beta/backlog/decisions/decision-1 - 결정.md", "# Beta ADR\n")
        self._touch(self.ws, "beta/README.md", "# Beta\n")
        self._touch(self.ws, "gamma/.github/workflows/ci.yml", "name: ci\n")

        fixed_now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)

        class _FrozenDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        real_walk = os.walk

        def make_shuffled_walk(seed: int):
            def _perm_key(name: str) -> int:
                acc = (seed + 1) * 2654435761
                for ch in name:
                    acc = ((acc * 16777619) ^ ord(ch)) & 0xFFFFFFFF
                return acc

            def _walk(top, *args, **kwargs):
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
                    dirnames.sort(key=_perm_key)
                    filenames.sort(key=_perm_key)
                    yield dirpath, dirnames, filenames

            return _walk

        target_a = self.root / "target-order-a"
        target_b = self.root / "target-order-b"
        with mock.patch.object(collector, "datetime", _FrozenDateTime):
            with mock.patch.object(collector.os, "walk", side_effect=make_shuffled_walk(11)):
                items_a, _, _, _ = collector.collect_all(self.ws, target_a, include_global=False, sanitize=True)
            with mock.patch.object(collector.os, "walk", side_effect=make_shuffled_walk(999)):
                items_b, _, _, _ = collector.collect_all(self.ws, target_b, include_global=False, sanitize=True)

        self.assertEqual([i.flat_filename for i in items_a], [i.flat_filename for i in items_b])
        self.assertEqual([i.sha256 for i in items_a], [i.sha256 for i in items_b])
        snap_a, _ = self._snapshot_tree(target_a)
        snap_b, _ = self._snapshot_tree(target_b)
        self.assertEqual(set(snap_a.keys()), set(snap_b.keys()))
        norm_a = {
            k: v.replace(str(target_a).encode(), b"<TARGET>").replace(str(target_a.resolve()).encode(), b"<TARGET>")
            for k, v in snap_a.items()
        }
        norm_b = {
            k: v.replace(str(target_b).encode(), b"<TARGET>").replace(str(target_b.resolve()).encode(), b"<TARGET>")
            for k, v in snap_b.items()
        }
        self.assertEqual(norm_a, norm_b)

    def test_edge_cases_long_ext_corrupt_manifest_broken_target_symlinks_and_trajectories(self) -> None:
        # 1) 매우 긴 확장자 및 제어문자가 포함된 경로에서도 MAX_FLAT_FILENAME_BYTES 불변식 보장
        huge_ext_path = "proj/sub/file." + ("x" * 300)
        flat_huge = collector.build_flat_filename("design", "workspace", huge_ext_path)
        self.assertLessEqual(len(flat_huge.encode("utf-8")), collector.MAX_FLAT_FILENAME_BYTES)
        ctrl_flat = collector.build_flat_filename("design", "workspace", "proj/a\nb\rc\x00d.md")
        self.assertNotIn("\n", ctrl_flat)
        self.assertNotIn("\r", ctrl_flat)
        self.assertNotIn("\x00", ctrl_flat)

        # 2) 손상된 MANIFEST.json 및 비객체 JSON 대상 키워드 검색 무크래시 (stderr + exit 1 계약)
        self.target.mkdir(parents=True, exist_ok=True)
        for bad_json in ("{BROKEN", "[]"):
            (self.target / "MANIFEST.json").write_text(bad_json, encoding="utf-8")
            stderr_buffer = io.StringIO()
            with contextlib.redirect_stderr(stderr_buffer):
                bad_exit_code = collector.run_keyword_search(self.target, "anything")
            self.assertEqual(bad_exit_code, 1)
            self.assertIn("읽거나 파싱할 수 없습니다", stderr_buffer.getvalue())

        # 3) 타겟 폴더에 깨진 심볼릭 링크·관리 디렉터리 자리에 심볼릭 링크가 있어도 안전 정리 후 정상 수집
        self._touch(self.ws, "proj/README.md", "# OK\n")
        (self.target / "by-repo").symlink_to("/nonexistent/by-repo")
        (self.target / "decision__broken_orphan.md").symlink_to("/nonexistent/orphan.md")
        (self.target / "custom_broken_link").symlink_to("/nonexistent/custom.txt")
        collector.collect_all(self.ws, self.target, include_global=False, clean_all=True)
        self.assertTrue((self.target / "by-repo").is_dir())
        self.assertFalse((self.target / "by-repo").is_symlink())
        self.assertFalse((self.target / "decision__broken_orphan.md").is_symlink())
        self.assertFalse((self.target / "custom_broken_link").is_symlink())

        # 4) 읽기 불가 파일(chmod 000)이 있어도 수집 전체가 크래시하지 않음 (non-root 환경)
        unreadable = self._touch(self.ws, "proj/unreadable.md", "# Secret perm\n")
        unreadable.chmod(0o000)
        try:
            if os.geteuid() != 0:
                items_u, _, _, _ = collector.collect_all(self.ws, self.target, include_global=False)
                self.assertTrue(any(it.display_rel_path == "proj/README.md" for it in items_u))
        finally:
            unreadable.chmod(0o644)

        # 5) 동일 날짜 + 동일 앞 8자리 세션 ID 충돌 시 두 세션 파일이 서로 덮어쓰지 않음
        s_a = collector.TrajectoryEvent(
            session_id="samepref-aaaa-1111", step_index=0, timestamp_iso="2026-12-10 10:00:00",
            sort_ts=1796864400.0, tool="Claude Code", project="proj", role="user",
            tool_name="", content="세션 A", source_path="~/.claude/projects/a.jsonl",
        )
        s_b = collector.TrajectoryEvent(
            session_id="samepref-bbbb-2222", step_index=0, timestamp_iso="2026-12-10 10:05:00",
            sort_ts=1796864700.0, tool="Claude Code", project="proj", role="user",
            tool_name="", content="세션 B", source_path="~/.claude/projects/b.jsonl",
        )
        traj_out = self.root / "traj-collision"
        collector.write_session_trajectory_archives(
            traj_out, {"samepref-aaaa-1111": [s_a], "samepref-bbbb-2222": [s_b]}, known_repos={"proj"}
        )
        md_files = sorted((traj_out / "trajectories" / "sessions" / "claude").glob("*.md"))
        self.assertEqual(len(md_files), 2)
        combined = "\n".join(p.read_text(encoding="utf-8") for p in md_files)
        self.assertIn("세션 A", combined)
        self.assertIn("세션 B", combined)


if __name__ == "__main__":
    unittest.main()


# ======== 노트 ========
# 1 하이픈 이름 모듈의 동적 로드
#   설명: 대상 파일명이 central-docs-collector.py라 일반 import가 안 된다. importlib으로 경로에서 직접 로드해
#     collector라는 이름으로 쓴다. 테스트가 수집기 안의 상수와 함수를 직접 참조하는 진입점이다.
#   관련: central-docs-collector.py
#   개념: 동적 모듈 로드(importlib.util.spec_from_file_location)
# 2 시크릿 차단 회귀 테스트
#   설명: .env, 토큰, 인증서, DB 캐시 등 수집하면 안 되는 파일 목록이 계속 차단되는지 확인한다.
#     수집기의 시크릿 차단 불변식을 지키는 핵심 테스트이므로 목록을 줄이지 않는다.
#   관련: central-docs-collector.py의 is_secret_or_blocked()
#   개념: 불변식, 회귀 테스트
# 3 홈 디렉터리 모의 치환
#   설명: CLAUDE_HOME과 GEMINI_HOME을 임시 폴더로 바꿔 끼워, 실제 ~/.claude와 ~/.gemini를 읽거나 건드리지 않고
#     전체 수집 파이프라인(collect_all)을 끝까지 검증한다.
#   관련: central-docs-collector.py, collector/runtime.py
#   개념: 모킹(mock.patch.object), 격리
# 4 위험한 타겟 폴더 거부
#   설명: 타겟이 워크스페이스 자체·상위(홈 포함)·하위일 때 ValueError가 나는지 확인한다.
#     이 가드가 없으면 수집 전 정리 단계가 원본을 지울 수 있다.
#   관련: central-docs-collector.py의 _validate_target_dir()
#   개념: 방어적 가드레일(Defensive Guardrail)
