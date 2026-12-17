# ---
# title: test_unit_domain_and_cli.py
# description: dedup·prompt_extractors·trajectory_claude·trajectory_formatter·cli·models·buckets·text_utils·markdown 경계·MC/DC 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] trajectory_formatter(11.24%), trajectory_claude(25.81%), models(43.94%), buckets(52.17%),
#   dedup(52.58%), markdown(52.38%), text_utils(54.64%), cli(59.22%), prompt_extractors(74.36%)에서
#   기본 정화 반전(sanitize), SIGTERM 가드, session_id 소실, bisect wraparound, MC/DC subagent 누락,
#   도구 출력 드롭 등 핵심 변이가 생존하던 오라클 공백을 결정적 단위 테스트로 메운다.
#   참고 도서: 유닛 테스팅 단위 테스트 Ch.4-5 (비자명 오라클·회귀 방지), 테스트 주도 개발 (Red-Green 반증),
#   레거시코드활용전략 (특성화 테스트), Code Complete 2 Ch.8 (경계값 검증).
#   참고 표준: Papadakis et al. (2019) Mutation Testing Advances (DOI: 10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021 (EP·BVA·MC/DC), ISTQB CTFL v4.0.1 Ch.4.
# [동작] 순수 L0/L1 도메인, L3 프롬프트·궤적 추출기, L4 CLI 파서·디스패치·시그널 가드를
#   격리된 TemporaryDirectory 및 주입 훅으로 직접 호출해 3-값 BVA와 MC/DC 조건을 검증한다.
# [확인] python3 -B -m unittest -v test_unit_domain_and_cli.py, mut-audit.py --min-score 85,
#   ruff check, source-header lint --strict로 검증한다.
# [한계] 실제 시스템 홈 디렉터리(~/.claude 등)에 접근하지 않으며 모든 외부 상태는 임시 디렉터리로 격리한다.
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import signal
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import (
    adapters,
    cli,
    domain,
    models,
    prompt_extractors,
    trajectory_claude,
)


def _prompt(
    text: str,
    sort_ts: float = 100.0,
    channel: str = "project-transcript",
    session_id: str = "sess-1",
    project: str = "~/proj",
    tool: str = "Claude Code",
) -> models.PromptRecord:
    return models.PromptRecord("2026-12-10 10:00:00", sort_ts, tool, channel, project, session_id, "/src", text)


class TestDedupAndPromptExtractorsGuards(unittest.TestCase):
    """collector/dedup.py 및 collector/prompt_extractors.py 경계·MC/DC 단위 오라클."""

    def test_dedup_bisect_window_boundaries_and_non_wraparound(self) -> None:
        dd = domain.dedup
        has_win = dd._has_timestamp_within_window
        self.assertFalse(has_win([], 100.0, 1.0))
        self.assertTrue(has_win([100.0], 100.0, 0.0))
        self.assertTrue(has_win([100.0, 200.0], 101.0, 1.0))
        self.assertFalse(has_win([100.0, 200.0], 101.1, 1.0))
        self.assertTrue(has_win([100.0, 200.0], 199.0, 1.0))
        self.assertFalse(has_win([100.0, 200.0], 198.9, 1.0))
        self.assertFalse(has_win([100.0, 200.0], 10.0, 5.0))
        self.assertFalse(has_win([100.0, 200.0], 250.0, 5.0))
        self.assertTrue(has_win([100.0, 200.0], 205.0, 5.0))

        self.assertEqual(dd._CHANNEL_PRIORITY, {
            "project-transcript": 0, "brain-transcript": 0, "codex-sqlite": 0,
            "codex-session": 0, "cursor-transcript": 0, "hook-session": 1,
            "history.jsonl": 2, "archive": 3,
        })
        self.assertEqual(dd._dedup_sort_key((0, _prompt("a", channel="unknown-chan")))[0], 2)
        self.assertEqual(dd._safe_finite_timestamp(True), 0.0)
        self.assertEqual(dd._safe_finite_timestamp("10"), 0.0)  # type: ignore[arg-type]
        self.assertEqual(dd._safe_finite_timestamp(float("nan")), 0.0)
        self.assertTrue(dd._is_filtered_out_prompt("<command-name>/help</command-name>", "~/p"))

        dedup_index = dd._PromptDedupIndex()
        dedup_index._session_timestamps[("Claude Code", "s1")] = [100.0]
        self.assertTrue(dedup_index._is_pasted_abbreviation(_prompt("x [Pasted text #1]", 150.0, "history.jsonl", "s1"), "x [Pasted text #1]", "s1", 150.0))
        self.assertFalse(dedup_index._is_pasted_abbreviation(_prompt("x [Pasted text #1]", 150.0, "project-transcript", "s1"), "x [Pasted text #1]", "s1", 150.0))
        self.assertFalse(dedup_index._is_pasted_abbreviation(_prompt("plain", 150.0, "history.jsonl", "s1"), "plain", "s1", 150.0))
        self.assertFalse(dedup_index._is_pasted_abbreviation(_prompt("x [Pasted text #1]", 150.0, "history.jsonl", "-"), "x [Pasted text #1]", "-", 150.0))
        self.assertFalse(dedup_index._is_pasted_abbreviation(_prompt("x [Pasted text #1]", 0.0, "history.jsonl", "s1"), "x [Pasted text #1]", "s1", 0.0))
        self.assertFalse(dedup_index._is_pasted_abbreviation(_prompt("x [Pasted text #1]", float("nan"), "history.jsonl", "s1"), "x [Pasted text #1]", "s1", float("nan")))
        self.assertIsNotNone(dedup_index.accept(_prompt("dash-sess", 300.0, "project-transcript", "")))
        self.assertNotIn(("Claude Code", "-"), dedup_index._session_timestamps)

        # Primary beats secondary SOLELY via source_priority (0 < 1), opposing lexicographic order ('z' > 'a')
        prim = _prompt("dup", 100.0, "project-transcript", "s1", project="~/z-primary")
        sec = _prompt("dup", 100.0, "project-transcript", "s1", project="~/a-secondary")
        self.assertEqual(dd.merge_and_deduplicate_prompt_records([prim], [sec])[0].project, "~/z-primary")
        self.assertEqual(dd.merge_and_deduplicate_prompt_records([sec], [prim])[0].project, "~/a-secondary")

        e1 = models.TrajectoryEvent("s1", 0, "2026-10-01 10:00:00", 100.0, "Claude Code", "p", "user", "", "old1", "/a")
        e2 = models.TrajectoryEvent("s1", 1, "2026-10-01 10:01:00", 101.0, "Claude Code", "p", "thought", "", "old2", "/a")
        e3 = models.TrajectoryEvent("s1", 2, "2026-10-01 10:02:00", 102.0, "Claude Code", "p", "user", "", "new3", "/a")
        arch = models.TrajectoryEvent("s_old", 0, "2026-09-01 09:00:00", 50.0, "Codex", "p", "user", "", "archived", "/b")
        merged_traj = dd.merge_trajectory_sessions({"s1": [e2, e3], "empty": []}, {"s1": [e1, e2], "s_old": [arch], "empty_old": []})
        self.assertEqual(set(merged_traj.keys()), {"s1", "s_old"})
        self.assertEqual([event.content for event in merged_traj["s1"]], ["old1", "old2", "new3"])
        self.assertEqual([event.content for event in merged_traj["s_old"]], ["archived"])
        self.assertEqual(set(dd.merge_trajectory_sessions({"s1": [e3]}, None).keys()), {"s1"})

    def test_dedup_merge_filters_session_id_windows_pasted_and_zero_ts(self) -> None:
        merge = domain.dedup.merge_and_deduplicate_prompt_records
        records = [
            _prompt(""),
            _prompt("[Request interrupted by user]"),
            _prompt("EXIT"),
            _prompt("[Pasted text #1 +15 lines]"),
            _prompt("tmp work", project="/tmp/scratch"),
            _prompt("priv tmp", project="/private/tmp/scratch"),
            _prompt("hello world", sort_ts=100.0, channel="project-transcript", session_id="real-sess-42"),
            _prompt("hello world", sort_ts=101.0, channel="project-transcript", session_id="real-sess-42"),
            _prompt("hello world", sort_ts=101.1, channel="project-transcript", session_id="real-sess-42"),
            _prompt("hello world", sort_ts=401.1, channel="history.jsonl", session_id="real-sess-42"),
            _prompt("hello world", sort_ts=401.2, channel="history.jsonl", session_id="real-sess-42"),
            _prompt("prefix [Pasted text #1 +9 lines]", sort_ts=221.1, channel="history.jsonl", session_id="real-sess-42"),
            _prompt("prefix [Pasted text #1 +9 lines]", sort_ts=221.2, channel="history.jsonl", session_id="real-sess-42"),
            _prompt("nonhist [Pasted text #1 +9 lines]", sort_ts=105.0, channel="project-transcript", session_id="other-sess"),
            _prompt("nosess [Pasted text #1 +9 lines]", sort_ts=105.0, channel="history.jsonl", session_id=""),
            _prompt("zero ts", sort_ts=0.0, session_id="sA"),
            _prompt("zero ts", sort_ts=0.0, session_id="sA"),
            _prompt("zero ts", sort_ts=0.0, session_id="sB"),
        ]
        merged = merge(records, [_prompt("from secondary", sort_ts=500.0, session_id="sec-1")])
        texts = [item.prompt_text for item in merged]
        self.assertEqual(texts.count("hello world"), 3)
        self.assertEqual(texts.count("prefix [Pasted text #1 +9 lines]"), 1)
        self.assertIn("nonhist [Pasted text #1 +9 lines]", texts)
        self.assertIn("nosess [Pasted text #1 +9 lines]", texts)
        self.assertEqual(texts.count("zero ts"), 2)
        self.assertIn("from secondary", texts)
        for excluded in ("[Pasted text #1 +15 lines]", "tmp work", "priv tmp", "EXIT"):
            self.assertNotIn(excluded, texts)
        kept_hello = [item for item in merged if item.prompt_text == "hello world"]
        self.assertTrue(all(item.session_id == "real-sess-42" for item in kept_hello))
        nosess = next(item for item in merged if item.prompt_text == "nosess [Pasted text #1 +9 lines]")
        self.assertEqual(nosess.session_id, "-")

    def _seed_four_tool_prompt_fixtures(self, runtime_context: adapters.runtime.RuntimeContext, fake_home: Path) -> None:
        c_proj = runtime_context.claude_home / "projects" / "p1"
        (c_proj / "subagents").mkdir(parents=True)
        (c_proj / "subagents" / "normal.jsonl").write_text(json.dumps({"type": "user", "message": {"content": "subagent-dir-skip"}}) + "\n", encoding="utf-8")
        (c_proj / "agent-solo.jsonl").write_text(json.dumps({"type": "user", "message": {"content": "agent-prefix-skip"}}) + "\n", encoding="utf-8")
        (c_proj / "main.jsonl").write_text(
            "\n".join([
                json.dumps({"type": "assistant", "message": {"content": "asst-skip"}}),
                json.dumps({"type": "user", "isMeta": True, "message": {"content": "meta-skip"}}),
                json.dumps({"type": "user", "timestamp": 1700000100, "cwd": str(fake_home / "p"), "sessionId": "m1", "message": {"content": "claude-kept"}}),
                json.dumps({"type": "user", "cwd": str(fake_home / "p"), "message": {"content": "claude-stem-fallback"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        (runtime_context.claude_home / "history.jsonl").write_text(json.dumps({"display": "claude-hist-kept", "timestamp": 1700000150, "project": str(fake_home / "p"), "sessionId": "h1"}) + "\n", encoding="utf-8")
        codex_sess = runtime_context.codex_home / "sessions" / "rollout.jsonl"
        codex_sess.parent.mkdir(parents=True)
        codex_sess.write_text(
            "\n".join([
                json.dumps({"type": "session_meta", "payload": {"id": "cx-1", "cwd": str(fake_home / "cx")}}),
                json.dumps({"type": "response_item", "payload": "not-dict"}),
                json.dumps({"type": "response_item", "timestamp": 1700000200, "payload": {"type": "message", "role": "assistant", "content": "cx-asst-skip"}}),
                json.dumps({"type": "response_item", "timestamp": 1700000201, "payload": {"type": "tool", "role": "user", "content": "cx-tool-skip"}}),
                json.dumps({"type": "response_item", "timestamp": 1700000202, "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "cx-user-kept"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        con_h = sqlite3.connect(str(runtime_context.codex_home / "thread_history_1.sqlite"))
        con_h.execute("CREATE TABLE thread_items (thread_id TEXT, created_at_ms INT, item_type TEXT, item_json TEXT)")
        con_h.execute("INSERT INTO thread_items VALUES (?, ?, ?, ?)", ("cx-sql", 1700000300000, "userMessage", json.dumps({"content": "cx-sqlite-kept"})))
        con_h.commit()
        con_h.close()
        cur_file = runtime_context.cursor_home / "projects" / "slug-1" / "agent-transcripts" / "s1.jsonl"
        cur_file.parent.mkdir(parents=True)
        cur_file.write_text(
            "\n".join([
                json.dumps({"role": "assistant", "message": {"content": "cur-asst-skip"}}),
                json.dumps({"role": "user", "timestamp": 1700000400, "message": {"content": [{"type": "text", "text": "<user_query>\nexact cursor prompt\n</user_query>"}]}}),
                json.dumps({"role": "user", "timestamp": 1700000405, "message": {"content": "plain cursor prompt"}}),
            ]) + "\n",
            encoding="utf-8",
        )
        agy_log = runtime_context.gemini_home / "antigravity" / "brain" / "conv1234567890" / ".system_generated" / "logs" / "transcript.jsonl"
        agy_log.parent.mkdir(parents=True)
        agy_log.write_text(json.dumps({"type": "USER_INPUT", "created_at": "2026-12-10T01:00:00Z", "content": "<USER_REQUEST>\nagy-kept\n</USER_REQUEST>"}) + "\n", encoding="utf-8")
        antigravity_cwd_log = runtime_context.gemini_home / "antigravity-cli" / "brain" / "conv-cwd-2" / ".system_generated" / "logs" / "transcript_full.jsonl"
        antigravity_cwd_log.parent.mkdir(parents=True)
        antigravity_cwd_log.write_text(
            json.dumps({"type": "SYSTEM", "content": f"Command Working Directory: {fake_home}/githubs/myrepo\n"}) + "\n"
            + json.dumps({"type": "USER_INPUT", "created_at": "2026-12-10T02:00:00Z", "content": "agy-cwd-kept"}) + "\n",
            encoding="utf-8",
        )
        (runtime_context.gemini_home / "antigravity-cli" / "history.jsonl").write_text(
            json.dumps({"display": "agy-hist-kept", "timestamp": "2026-12-10T03:00:00Z", "conversationId": "ch1"}) + "\n",
            encoding="utf-8",
        )

    def test_prompt_extractors_mcdc_subagents_codex_and_cursor_strip(self) -> None:
        self.assertEqual(prompt_extractors.extract_codex_text("  hi  "), "hi")
        self.assertEqual(prompt_extractors.extract_codex_text([{"type": "input_text", "text": "a"}, {"type": "other", "text": "x"}, {"type": "text", "text": "b"}]), "a\nb")
        self.assertEqual(prompt_extractors.extract_codex_text(123), "")

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            self.assertEqual(prompt_extractors.load_existing_prompt_records(root / "no.jsonl"), [])
            existing_ds = root / "existing.jsonl"
            existing_ds.write_text(json.dumps({"prompt_text": "loaded-old", "sort_ts": 50.0}) + "\n", encoding="utf-8")
            loaded_old = prompt_extractors.load_existing_prompt_records(existing_ds)[0]
            self.assertEqual((loaded_old.prompt_text, loaded_old.sort_ts), ("loaded-old", 50.0))
            self.assertEqual(prompt_extractors.extract_all_prompt_records(runtime_context=runtime_context), [])
            self._seed_four_tool_prompt_fixtures(runtime_context, fake_home)

            extracted = prompt_extractors.extract_all_prompt_records(runtime_context=runtime_context)
            by_text = {item.prompt_text: item for item in extracted}
            for expected in ("claude-kept", "claude-stem-fallback", "claude-hist-kept", "cx-user-kept", "cx-sqlite-kept", "exact cursor prompt", "plain cursor prompt", "agy-kept", "agy-cwd-kept", "agy-hist-kept"):
                self.assertIn(expected, by_text)
            for excluded in ("subagent-dir-skip", "agent-prefix-skip", "asst-skip", "meta-skip", "cx-asst-skip", "cx-tool-skip", "cur-asst-skip"):
                self.assertNotIn(excluded, by_text)
            self.assertEqual(by_text["claude-kept"].session_id, "m1")
            self.assertEqual((by_text["claude-hist-kept"].project, by_text["claude-hist-kept"].session_id), ("~/p", "h1"))
            self.assertEqual((by_text["agy-hist-kept"].project, by_text["agy-hist-kept"].session_id), ("~/.gemini/antigravity-cli", "ch1"))
            self.assertGreater(by_text["claude-stem-fallback"].sort_ts, 0.0)
            self.assertEqual(by_text["cx-user-kept"].session_id, "cx-1")
            self.assertEqual(by_text["cx-user-kept"].project, "~/cx")
            self.assertEqual(by_text["cx-sqlite-kept"].session_id, "cx-sql")
            self.assertEqual(by_text["exact cursor prompt"].project, "~/.cursor/projects/slug-1")
            self.assertEqual(by_text["agy-kept"].project, "~/.gemini/antigravity/brain/conv1234")
            self.assertEqual(by_text["agy-cwd-kept"].project, "~/githubs/myrepo")


class TestTrajectoryClaudeAndFormatterGuards(unittest.TestCase):
    """collector/trajectory_claude.py 및 collector/trajectory_formatter.py 단위 오라클."""

    def test_trajectory_claude_extraction_mcdc_ismeta_and_temp_exclusion(self) -> None:
        self.assertEqual(trajectory_claude._extract_tool_result_text([{"text": "l1"}, "bad", {"text": "l2"}]), "l1\nl2")
        self.assertEqual(trajectory_claude._extract_tool_result_text("raw"), "raw")
        self.assertEqual(trajectory_claude._extract_tool_result_text(None), "")

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=root / "home")
            proj = runtime_context.claude_home / "projects" / "p1"
            (proj / "subagents").mkdir(parents=True)
            (proj / "subagents" / "normal.jsonl").write_text(json.dumps({"type": "user", "message": {"content": "skip1"}}) + "\n", encoding="utf-8")
            (proj / "agent-only.jsonl").write_text(json.dumps({"type": "user", "message": {"content": "skip2"}}) + "\n", encoding="utf-8")
            (proj / "tmp-sess.jsonl").write_text(json.dumps({"type": "user", "cwd": "/tmp/ephem", "message": {"content": "skip-tmp"}}) + "\n", encoding="utf-8")
            (proj / "empty-sess.jsonl").write_text(json.dumps({"type": "user", "isMeta": True, "message": {"content": "meta-only"}}) + "\n", encoding="utf-8")
            (proj / "real-sess.jsonl").write_text(
                "\n".join([
                    json.dumps({"type": "user", "message": "not-a-dict"}),
                    json.dumps({"type": "user", "isMeta": True, "cwd": str(runtime_context.home_dir / "app"), "sessionId": "real-1", "message": {"content": "meta-ignored"}}),
                    json.dumps({"type": "user", "cwd": str(runtime_context.home_dir / "app"), "sessionId": "real-1", "timestamp": 1700000100, "message": {"content": "[Request interrupted by user]"}}),
                    json.dumps({"type": "user", "sessionId": "real-1", "timestamp": 1700000101, "message": {"content": "real user prompt"}}),
                    json.dumps({"type": "assistant", "sessionId": "real-1", "timestamp": 1700000102, "message": {"content": "str-not-list"}}),
                    json.dumps({"type": "system", "sessionId": "real-1", "timestamp": 1700000102, "message": {"content": [{"type": "text", "text": "sys-skip"}]}}),
                    json.dumps({"type": "assistant", "sessionId": "real-1", "timestamp": 1700000102, "message": {"content": [
                        "skip-str",
                        {"type": "text", "text": "assistant reply"},
                        {"type": "tool_use", "id": "tu-9", "name": "Bash", "input": {"command": "echo ok"}},
                    ]}}),
                    json.dumps({"type": "user", "sessionId": "real-1", "timestamp": 1700000103, "message": {"content": [
                        "non-dict-user-block",
                        {"type": "tool_result", "tool_use_id": "tu-9", "content": [{"text": "ok-output"}]},
                        {"type": "tool_result", "tool_use_id": "tu-unknown", "content": "   "},
                    ]}}),
                ]) + "\n",
                encoding="utf-8",
            )

            sessions = trajectory_claude.extract_claude_trajectories(runtime_context)
            self.assertEqual(set(sessions.keys()), {"real-1"})
            events = sessions["real-1"]
            self.assertEqual([event.step_index for event in events], [0, 1, 2, 3])
            self.assertEqual([(event.role, event.tool_name, event.content) for event in events], [
                ("user", "", "real user prompt"),
                ("assistant", "", "assistant reply"),
                ("tool_call", "Bash", "$ echo ok"),
                ("tool_result", "Bash", "ok-output"),
            ])
            self.assertEqual(events[0].project, "~/app")

    def test_trajectory_formatter_all_summarizers_and_tool_output_modes(self) -> None:
        tf, max_arg, max_out = domain.trajectory_formatter, 600, 1200
        self.assertEqual(tf._summarize_command_args({}), "(empty command)")
        self.assertEqual(tf._summarize_command_args({"CommandLine": "ls -la", "toolSummary": "List", "BypassSandbox": True}), "[List]\n(BypassSandbox=true)\n$ ls -la")
        self.assertEqual(tf._summarize_command_args({"command": "x" * 2000}), "$ " + ("x" * 2000))
        long_command = tf._summarize_command_args({"command": "x" * 2001})
        self.assertTrue(long_command.startswith("$ " + ("x" * 1900) + "\n... [중략: 전체 2,001 chars]"))

        self.assertIn("mode=create | 0 B (0줄)", tf._summarize_write_args({"Path": "/a", "Content": ""}))
        self.assertIn("mode=overwrite | 3 B (2줄)", tf._summarize_write_args({"file_path": "/a", "content": "a\nb", "Overwrite": True}))
        self.assertIn("mode=append | 1 B (1줄)", tf._summarize_write_args({"Path": "/a", "Content": "x", "Append": True}))
        self.assertEqual(tf._summarize_edit_args({"file_path": "/e.py", "old_string": "abc", "new_string": "abcdef"}), "path=/e.py | target=3 B -> replacement=6 B")
        self.assertEqual(tf._summarize_read_args({"Path": "/r.py"}), "path=/r.py")
        self.assertEqual(tf._summarize_read_args({"Path": "/r.py", "StartLine": 5}), "path=/r.py (L5-None)")
        self.assertEqual(tf._summarize_read_args({"file_path": "/r.py", "offset": 10, "limit": 20}), "path=/r.py (L10-20)")
        self.assertEqual(tf._summarize_question_args({}), "ask_question")
        self.assertEqual(tf._summarize_question_args({"questions": []}), "ask_question")
        self.assertEqual(tf._summarize_question_args({"questions": "not-list"}), "ask_question")
        self.assertEqual(tf._summarize_question_args({"questions": [{"question": "Q1?"}, {"question": "Q2?"}]}), "Q1? / Q2?")
        self.assertEqual(tf._summarize_question_args({"questions": [{"question": ""}]}), "ask_question")
        self.assertNotIn("chars)", tf._summarize_subagent_args({"TypeName": "r", "Role": "a", "Prompt": "P" * max_arg}))
        self.assertIn(f"{max_arg + 1:,} chars", tf._summarize_subagent_args({"TypeName": "r", "Role": "a", "Prompt": "P" * (max_arg + 1)}))
        self.assertEqual(tf._summarize_search_args({"query": "rfc 8259"}), "query=rfc 8259")
        self.assertEqual(tf._summarize_search_args({"query": "rfc", "domain": "ietf.org"}), "query=rfc | domain=ietf.org")

        self.assertEqual(tf.summarize_tool_call_args("any", "S" * max_arg), "S" * max_arg)
        self.assertIn("chars)", tf.summarize_tool_call_args("any", "S" * (max_arg + 1)))
        self.assertEqual(tf.summarize_tool_call_args("WebSearch", {"query": "q"}), "query=q")
        exact_json_value = "V" * (max_arg - len('{"k": ""}'))
        self.assertNotIn("chars)", tf.summarize_tool_call_args("custom_tool", {"k": exact_json_value}))
        self.assertIn("chars)", tf.summarize_tool_call_args("custom_tool", {"k": exact_json_value + "X"}))

        self.assertEqual(tf.summarize_tool_output("Bash", "   "), "")
        self.assertEqual(tf.summarize_tool_output("Bash", "10 passed"), "10 passed")
        self.assertIn("[read_file 본문 생략:", tf.summarize_tool_output("read_file", "line1\nline2"))
        self.assertIn("[read_file 본문 생략:", tf.summarize_tool_output("Bash", "Showing lines 1-5 of 10\ncode"))
        self.assertIn("[read_file 본문 생략:", tf.summarize_tool_output("Bash", ("a" * 238) + "\nShowing lines 1-2 of 5"))
        self.assertNotIn("[read_file 본문 생략:", tf.summarize_tool_output("Bash", ("a" * 240) + "\nShowing lines 1-2 of 5"))
        self.assertEqual(tf.summarize_tool_output("Bash", "M" * max_out), "M" * max_out)
        over_max = "H" * 100 + ("M" * max_out) + "T" * 100
        truncated = tf.summarize_tool_output("Bash", over_max)
        head_len = int(max_out * 0.58)
        tail_len = max(120, max_out - head_len - 80)
        self.assertIn(f"중략 {len(over_max) - head_len - tail_len:,} chars", truncated)
        self.assertTrue(truncated.startswith("H") and truncated.endswith("T"))


class TestCliModelsBucketsTextAndMarkdownGuards(unittest.TestCase):
    """collector/cli.py, models.py, buckets.py, text_utils.py, markdown.py 단위 오라클."""

    def test_cli_interval_bva_flag_forwarding_signals_and_real_redaction(self) -> None:
        self.assertEqual(cli._parse_launchd_interval("60"), 60)
        self.assertEqual(cli._parse_launchd_interval("61"), 61)
        for bad in ("59", "0", "abc"):
            with self.assertRaises(argparse.ArgumentTypeError):
                cli._parse_launchd_interval(bad)
        self.assertEqual(cli._strip_trailing_end_of_options(["-w", "--", "--"]), ["-w", "--"])
        self.assertEqual(cli._strip_trailing_end_of_options(["--skip-test", "--"]), ["--skip-test"])
        self.assertEqual(cli._strip_trailing_end_of_options(["--", "extra"]), ["--", "extra"])

        captured: list[dict[str, object]] = []
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "ws", root / "tg"
            workspace_dir.mkdir()
            hooks = cli.CliActionHooks(
                run_self_tests=lambda v: None,
                install_launchd_agent=lambda **kw: Path("."),
                uninstall_launchd_agent=lambda: True,
                print_launchd_status=lambda: 7,
                run_keyword_search=lambda t, k: 3,
                collect_all=lambda **kw: (captured.append(kw), ([], 0, target / "INDEX.md", target / "MANIFEST.json"))[1],
            )
            with contextlib.redirect_stdout(io.StringIO()):
                cli.run_cli(["--skip-test", "-w", str(workspace_dir), "-t", str(target)], hooks=hooks)
                cli.run_cli(["--skip-test", "--no-global", "--no-tasks", "--clean-all", "--no-sanitize", "--git-snapshot", "-w", str(workspace_dir), "-t", str(target)], hooks=hooks)
                cli.run_cli(["--skip-test", "--git-push", "-w", str(workspace_dir), "-t", str(target)], hooks=hooks)
                cli.run_cli(["--uninstall-launchd", "-w", str(workspace_dir), "-t", str(target)], hooks=hooks)
            self.assertEqual(len(captured), 3)
            self.assertEqual(captured[0]["sanitize"], True)
            self.assertEqual(captured[0]["include_global"], True)
            self.assertEqual(captured[0]["git_snapshot"], False)
            self.assertEqual(captured[1]["sanitize"], False)
            self.assertEqual(captured[1]["include_global"], False)
            self.assertEqual(captured[1]["git_snapshot"], True)
            self.assertEqual(captured[1]["git_push"], False)
            self.assertEqual(captured[2]["git_snapshot"], True)
            self.assertEqual(captured[2]["git_push"], True)

    def test_cli_signals_exit_codes_and_non_dir_guard(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "ws", root / "tg"
            workspace_dir.mkdir()
            hooks = cli.CliActionHooks(
                run_self_tests=lambda v: None, install_launchd_agent=lambda **kw: Path("."),
                uninstall_launchd_agent=lambda: True, print_launchd_status=lambda: 7,
                run_keyword_search=lambda t, k: 3,
                collect_all=lambda **kw: ([], 0, target / "INDEX.md", target / "MANIFEST.json"),
            )
            with self.assertRaises(SystemExit) as status_exit:
                cli.run_cli(["--launchd-status"], hooks=hooks)
            self.assertEqual(status_exit.exception.code, 7)
            with self.assertRaises(SystemExit) as find_exit:
                cli.run_cli(["-t", str(target), "-f", "q"], hooks=hooks)
            self.assertEqual(find_exit.exception.code, 3)
            ok_find_hooks = cli.CliActionHooks(
                run_self_tests=lambda v: None, install_launchd_agent=lambda **kw: Path("."),
                uninstall_launchd_agent=lambda: False, print_launchd_status=lambda: 0,
                run_keyword_search=lambda t, k: 0,
                collect_all=lambda **kw: ([], 0, target / "INDEX.md", target / "MANIFEST.json"),
            )
            cli.run_cli(["-t", str(target), "-f", "q"], hooks=ok_find_hooks)
            reg_file = root / "reg.txt"
            reg_file.write_text("x", encoding="utf-8")
            dangling_sym = root / "dangling_sym"
            dangling_sym.symlink_to(root / "no_such")
            self.assertTrue(cli._is_existing_non_directory(reg_file))
            self.assertTrue(cli._is_existing_non_directory(dangling_sym))
            self.assertFalse(cli._is_existing_non_directory(workspace_dir))

            kb_hooks = cli.CliActionHooks(
                run_self_tests=lambda v: (_ for _ in ()).throw(KeyboardInterrupt()),
                install_launchd_agent=lambda **kw: Path("."), uninstall_launchd_agent=lambda: False,
                print_launchd_status=lambda: 0, run_keyword_search=lambda t, k: 0,
                collect_all=lambda **kw: ([], 0, target / "INDEX.md", target / "MANIFEST.json"),
            )
            with self.assertRaises(SystemExit) as kb_exit:
                cli.run_cli(["-w", str(workspace_dir), "-t", str(target)], hooks=kb_hooks)
            self.assertEqual(kb_exit.exception.code, 130)

            with self.assertRaises(SystemExit) as sig_exit:
                cli._handle_sigterm(signal.SIGTERM, None)
            self.assertEqual(sig_exit.exception.code, 143)
            before_handler = signal.getsignal(signal.SIGTERM)
            with cli._sigterm_guard(False):
                self.assertEqual(signal.getsignal(signal.SIGTERM), before_handler)
            with cli._sigterm_guard(True):
                self.assertEqual(signal.getsignal(signal.SIGTERM), cli._handle_sigterm)
            self.assertEqual(signal.getsignal(signal.SIGTERM), before_handler)

    def test_cli_target_resolution_notify_hook_and_broken_pipe_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            default_workspace = fake_home / "githubs"
            custom_workspace = root / "other_parent" / "custom_ws"
            default_workspace.mkdir(parents=True)
            custom_workspace.mkdir(parents=True)
            runtime_context = adapters.runtime.RuntimeContext(
                home_dir=fake_home, default_target_dir=fake_home / "custom-central-docs",
            )
            with mock.patch.object(Path, "exists", side_effect=OSError("perm")):
                self.assertFalse(cli._is_existing_non_directory(root / "any"))

            args_default = argparse.Namespace(workspace=default_workspace, target=None)
            self.assertEqual(cli._resolve_workspace_and_target(args_default, runtime_context)[1], (fake_home / "custom-central-docs").resolve())
            args_custom = argparse.Namespace(workspace=custom_workspace, target=None)
            self.assertEqual(cli._resolve_workspace_and_target(args_custom, runtime_context)[1], (custom_workspace.parent / "central-docs").resolve())

            for notify_flag, exit_code, expect_notify in ((True, 1, True), (False, 1, False), (True, 0, False), (True, None, False)):
                fail_hooks = cli.CliActionHooks(
                    run_self_tests=lambda v, code=exit_code: (_ for _ in ()).throw(SystemExit(code)),
                    install_launchd_agent=lambda **kw: Path("."), uninstall_launchd_agent=lambda: False,
                    print_launchd_status=lambda: 0, run_keyword_search=lambda t, k: 0,
                    collect_all=lambda **kw: ([], 0, root / "I", root / "M"),
                )
                with (
                    mock.patch.object(cli, "send_macos_notification") as spy_notify,
                    self.assertRaises(SystemExit) as raised_exit,
                ):
                    cli._run_pre_collect_tests(argparse.Namespace(skip_test=False, notify=notify_flag), fail_hooks)
                self.assertEqual(raised_exit.exception.code, exit_code)
                self.assertEqual(spy_notify.call_count, 1 if expect_notify else 0)

            with mock.patch.object(sys.stdout, "flush", side_effect=BrokenPipeError()), mock.patch.object(cli, "_silence_broken_pipe_stdout") as spy_silence:
                self.assertTrue(cli._flush_stdout_safely())
                self.assertEqual(spy_silence.call_count, 1)

            def _make_hooks(action: object) -> cli.CliActionHooks:
                return cli.CliActionHooks(
                    run_self_tests=action,  # type: ignore[arg-type]
                    install_launchd_agent=lambda **kw: Path("."), uninstall_launchd_agent=lambda: False,
                    print_launchd_status=lambda: 0, run_keyword_search=lambda t, k: 0,
                    collect_all=lambda **kw: ([], 0, root / "I", root / "M"),
                )

            with mock.patch.object(cli, "_flush_stdout_safely", return_value=True), self.assertRaises(SystemExit) as flush_exit:
                cli.run_cli(["-w", str(default_workspace), "-t", str(root / "tg"), "--uninstall-launchd"], hooks=_make_hooks(lambda v: None))
            self.assertEqual(flush_exit.exception.code, 141)
            with mock.patch.object(cli, "_silence_broken_pipe_stdout") as spy_bp, self.assertRaises(SystemExit) as pipe_exit:
                cli.run_cli(["--test"], hooks=_make_hooks(lambda v: (_ for _ in ()).throw(BrokenPipeError())))
            self.assertEqual((pipe_exit.exception.code, spy_bp.call_count), (141, 1))
            for exit_code, flush_broken, expected_code in ((0, True, 141), (None, True, 141), (2, True, 2), (0, False, 0)):
                with mock.patch.object(cli, "_flush_stdout_safely", return_value=flush_broken), self.assertRaises(SystemExit) as sysexit_err:
                    cli.run_cli(["--test"], hooks=_make_hooks(lambda v, code=exit_code: (_ for _ in ()).throw(SystemExit(code))))
                self.assertEqual(sysexit_err.exception.code, expected_code)

    def test_cli_end_to_end_default_redaction_vs_no_sanitize_and_global(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir = fake_home / "githubs"
            (workspace_dir / "app").mkdir(parents=True)
            (workspace_dir / "app" / "CLAUDE.md").write_text("# App\nkey=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            tg_default, tg_raw = root / "tg_default", root / "tg_raw"

            out_default, out_raw = io.StringIO(), io.StringIO()
            with mock.patch.object(cli, "run_self_tests") as spy_self_tests:
                with contextlib.redirect_stdout(out_default):
                    cli.run_cli(["--skip-test", "-w", str(workspace_dir), "-t", str(tg_default)], runtime_context=runtime_context)
                with contextlib.redirect_stdout(out_raw):
                    cli.run_cli(["--skip-test", "--no-global", "--no-sanitize", "-w", str(workspace_dir), "-t", str(tg_raw)], runtime_context=runtime_context)
            self.assertEqual(spy_self_tests.call_count, 0)
            summary_lines = out_default.getvalue().splitlines()
            agent_line = next(line for line in summary_lines if "AI 에이전트 & Antigravity" in line)
            decision_line = next(line for line in summary_lines if "의사결정 (Decisions & ADR)" in line)
            self.assertIn("총   1개 (MD   1개 / 비-MD   0개)", agent_line)
            self.assertIn("총   0개 (MD   0개 / 비-MD   0개)", decision_line)
            self.assertIn("글로벌 AI 경로 포함", out_default.getvalue())
            self.assertIn("프롬프트 전수 추출 결과", out_default.getvalue())
            self.assertNotIn("글로벌 AI 경로 포함", out_raw.getvalue())
            self.assertNotIn("프롬프트 전수 추출 결과", out_raw.getvalue())

            sanitized_flat = (tg_default / "agent__app__CLAUDE.md").read_text(encoding="utf-8")
            self.assertIn("[REDACTED_API_KEY]", sanitized_flat)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sanitized_flat)
            self.assertTrue((tg_default / "prompts").is_dir())
            self.assertTrue((tg_default / "trajectories").is_dir())

            raw_flat = (tg_raw / "agent__app__CLAUDE.md").read_text(encoding="utf-8")
            self.assertIn("AKIAIOSFODNN7EXAMPLE", raw_flat)
            self.assertFalse((tg_raw / "prompts").exists())
            self.assertFalse((tg_raw / "trajectories").exists())

    def test_cli_pipe_json_and_ndjson_modes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir = fake_home / "githubs"
            (workspace_dir / "app").mkdir(parents=True)
            (workspace_dir / "app" / "CLAUDE.md").write_text("# App\n", encoding="utf-8")
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            target_dir = root / "tg_pipe"

            json_out, json_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(json_out), contextlib.redirect_stderr(json_err):
                cli.run_cli(["--skip-test", "--no-global", "--json", "-w", str(workspace_dir), "-t", str(target_dir)], runtime_context=runtime_context)
            envelope = json.loads(json_out.getvalue())
            self.assertEqual((envelope["schema_version"], envelope["tool"], envelope["command"], envelope["verdict"]), (1, "central-docs", "collect", "PASS"))
            self.assertEqual(envelope["summary"]["files"], 1)
            self.assertIn("스캔 시작 워크스페이스", json_err.getvalue())

            find_out = io.StringIO()
            with contextlib.redirect_stdout(find_out):
                cli.run_cli(["-f", "CLAUDE", "--format", "ndjson", "-t", str(target_dir)], runtime_context=runtime_context)
            find_record = json.loads(find_out.getvalue().strip().splitlines()[0])
            self.assertEqual((find_record["command"], find_record["verdict"]), ("find", "PASS"))

            status_out = io.StringIO()
            with mock.patch.object(sys, "platform", "darwin"), contextlib.redirect_stdout(status_out), self.assertRaises(SystemExit) as status_exit:
                cli.run_cli(["--launchd-status", "--json"], runtime_context=runtime_context)
            self.assertEqual(status_exit.exception.code, 1)
            self.assertEqual(json.loads(status_out.getvalue())["command"], "launchd-status")

            legacy_hooks = cli.CliActionHooks(
                run_self_tests=lambda v: None, install_launchd_agent=lambda **kw: Path("."),
                uninstall_launchd_agent=lambda: False, print_launchd_status=lambda: 0,
                run_keyword_search=lambda t, k: 0, collect_all=lambda **kw: ([], 0, root / "I", root / "M"),
            )
            with self.assertRaises(SystemExit) as legacy_exit:
                cli.run_cli(["--launchd-status", "--json"], hooks=legacy_hooks)
            self.assertEqual(legacy_exit.exception.code, 0)
            cli.run_cli(["-f", "ok", "--json", "-t", str(target_dir)], hooks=legacy_hooks)

    def test_models_value_objects_coercion_and_prompt_buckets(self) -> None:
        self.assertEqual(_prompt("epoch", sort_ts=123.5).sort_timestamp_epoch, 123.5)
        trajectory_sample = models.TrajectoryEvent("s1", 0, "2026-12-10 10:00:00", 456.25, "Claude Code", "p", "user", "", "hi", "/s")
        self.assertEqual(trajectory_sample.sort_timestamp_epoch, 456.25)
        self.assertEqual(models.TrajectoryStats(), models.TrajectoryStats(0, 0))
        self.assertEqual(models.TrajectoryStats.coerce(None), models.TrajectoryStats(0, 0))
        self.assertEqual(models.TrajectoryStats.coerce((3, 17)), models.TrajectoryStats(3, 17))
        self.assertEqual(models.TrajectoryStats(3, 17).as_tuple(), (3, 17))
        self.assertEqual(models._str_field({"a": "", "b": "ok"}, ("a", "b"), "d"), "ok")
        self.assertEqual(models._str_field({}, "a", "d"), "d")
        self.assertEqual(models._int_field({"a": True, "b": "bad", "c": "9"}, ("a", "b", "c"), 1), 9)
        self.assertEqual(models._int_field({}, "missing"), 0)
        self.assertEqual(models._int_field({"a": True}, "a", 5), 5)

        sc = models.ScanCandidate.coerce((Path("/a"), "c", "s", "p", "workspace", "p/a"))
        self.assertEqual(sc.to_legacy_tuple()[1], "c")
        rr = models.RedactionRule.coerce(("CAT", "T", "R"))
        self.assertEqual(rr.to_legacy_tuple(), ("CAT", "T", "R"))
        gc = models.GitCommitRecord.coerce({"hash": "h", "sig_status": "G", "subject": "s"})
        self.assertEqual(gc.signature_status, "G")
        self.assertEqual(gc.to_dict()["sig_status"], "G")
        sm = models.SessionArchiveMeta.coerce({"session_id": "s1", "user_cnt": 2, "first_ts": "t1", "md_size": 10})
        self.assertEqual(sm.parts, 1)
        self.assertEqual(sm.role_counts.user, 2)
        self.assertEqual(sm.to_dict()["md_size"], 10)
        self.assertEqual(models.ShowcasePageMeta("T", "t", "2026-12", 1, 2, "r", 3, "f", "l", 9).to_dict()["ym"], "2026-12")
        self.assertEqual(models.CollectOptions.from_kwargs({"sanitize": False}).sanitize, False)
        with self.assertRaises(TypeError):
            models.CollectOptions.from_kwargs({"bogus": True})
        snap = models.AuditSnapshot(Path("/t"), Path("/w"), [], 0, 0, {}, {}, trajectory_stats=(2, 9))
        self.assertEqual(snap.normalized_trajectory_stats, models.TrajectoryStats(2, 9))

        recs = [
            _prompt("c", tool="Claude Code"),
            _prompt("a", tool="Antigravity CLI"),
            _prompt("x", tool="Codex"),
            _prompt("u", tool="Cursor"),
            _prompt("o", tool="OtherAI"),
        ]
        buckets = models.PromptToolBuckets.from_records(recs)
        self.assertEqual([r.prompt_text for r in buckets.claude], ["c"])
        self.assertEqual([r.prompt_text for r in buckets.antigravity], ["a"])
        self.assertEqual([r.prompt_text for r in buckets.codex], ["x"])
        self.assertEqual([r.prompt_text for r in buckets.cursor], ["u"])
        self.assertEqual([r.prompt_text for r in buckets.claude_and_antigravity], ["c", "a"])
        self.assertEqual([r.prompt_text for r in buckets.other], ["x", "u", "o"])
        self.assertEqual(len(buckets.all_records), 5)

    def test_buckets_resolution_sanitization_and_known_repos(self) -> None:
        bk = domain.buckets
        home = Path("/Users/alice/")
        prefixes = bk._home_base_prefixes(home)
        self.assertIn("/Users/alice", prefixes)
        self.assertIn("/Users/coralstay", prefixes)
        self.assertIn("/home/coralstay", prefixes)
        self.assertNotIn("", bk._home_base_prefixes(Path("/")))

        known = {"dev-tools/central-docs-collector", "coralstay-software-factory/agent-orchestrator", "upkeep", "a/b/c"}
        self.assertEqual(bk.resolve_repo_bucket("~/github-gardenning", "", known), "github-gardenning")
        self.assertEqual(bk.resolve_repo_bucket("/Users/alice/github-gardenning/sub", "", known, home_dir=home), "github-gardenning")
        self.assertEqual(bk.resolve_repo_bucket("~/githubs/coralstay-software-factory/components/agent-orchestrator", "", known), "coralstay-software-factory/agent-orchestrator")
        self.assertEqual(bk.resolve_repo_bucket("~/githubs/coralstay-software-factory/components", "", known), "_global")
        self.assertEqual(bk.resolve_repo_bucket("~/githubs/a/b/c/d", "", known), "a/b/c")
        self.assertEqual(bk.resolve_repo_bucket("~/githubs/", "", known), "_global")
        self.assertEqual(bk.resolve_repo_bucket("/Users/alice/githubs/dev-tools/central-docs-collector/x", "", known, home_dir=home), "dev-tools/central-docs-collector")
        self.assertEqual(bk.resolve_repo_bucket("~/githubs/langtoolchain/x", "", known), "dev-tools/dev-toolchain")
        self.assertEqual(bk.resolve_repo_bucket("unknown", "~/.claude/projects/-Users-alice-githubs-upkeep/memory/MEMORY.md", known), "upkeep")
        self.assertIsNone(bk._match_claude_memory_bucket("/projects/only/no-mem.md", known))
        self.assertIsNone(bk._match_claude_memory_bucket("/memory/only/no-proj.md", known))
        self.assertEqual(bk.resolve_repo_bucket("unknown", "~/.claude/projects/-Users-alice-coralstay-software-factory-components-agent-orchestrator/memory/M.md", known), "coralstay-software-factory/agent-orchestrator")
        self.assertEqual(bk.resolve_repo_bucket("unknown", "~/.claude/projects/-Users-alice-langtoolchain/memory/M.md", known), "dev-tools/dev-toolchain")
        self.assertEqual(bk.resolve_repo_bucket("/any/langtoolchain", "", known), "dev-tools/dev-toolchain")
        self.assertEqual(bk.resolve_repo_bucket("unmatched", "plain/path.md", known), "_global")

        self.assertEqual(bk.sanitize_bucket_path("../a/./b"), "a/b")
        self.assertEqual(bk.sanitize_bucket_path("../.."), "_global")
        workspace_item = models.CollectedItem("design", "s", "dev-tools/a", "workspace", "/s", "r", "f", ".md", 1, "t", "h")
        gl_item = models.CollectedItem("design", "s", "global-claude", "global-claude", "/s", "r", "f", ".md", 1, "t", "h")
        self.assertEqual(bk.build_known_repos([workspace_item, gl_item], {"../extra": []}), {"dev-tools/a", "extra"})

    def test_text_utils_timestamps_project_and_flatname_boundaries(self) -> None:
        tu = domain.text_utils
        self.assertTrue(tu.is_safe_single_filename("ok-1.md"))
        for bad_name in ("", ".", "..", "../a", "a/b", "a\\b", "a\x00b", "/abs"):
            self.assertFalse(tu.is_safe_single_filename(bad_name), repr(bad_name))
        self.assertEqual(tu.extract_claude_user_text({"content": ["bad", {"type": "tool_result", "text": "x"}, {"type": "text", "text": "ok"}]}), "ok")
        self.assertEqual(tu._scale_epoch_to_seconds(1e11), 1e11)
        self.assertAlmostEqual(tu._scale_epoch_to_seconds(1e11 + 1000.0), (1e11 + 1000.0) / 1000.0)
        self.assertAlmostEqual(tu._scale_epoch_to_seconds(1e14), 1e14 / 1000.0)
        self.assertAlmostEqual(tu._scale_epoch_to_seconds(1e14 + 1e6), (1e14 + 1e6) / 1e6)
        self.assertAlmostEqual(tu._scale_epoch_to_seconds(1e17), 1e17 / 1e6)
        self.assertAlmostEqual(tu._scale_epoch_to_seconds(1e17 + 1e9), (1e17 + 1e9) / 1e9)
        self.assertIsNone(tu._format_epoch_local(True))  # type: ignore[arg-type]
        self.assertIsNone(tu._format_epoch_local(float("nan")))
        self.assertIsNone(tu._parse_numeric_timestamp(True))
        self.assertIsNone(tu._parse_numeric_timestamp(float("inf")))
        self.assertIsNone(tu._parse_numeric_timestamp("2026-12-10"))
        self.assertEqual(tu.parse_timestamp("2026-12-10T00:00:00Z")[1], 1796860800.0)
        self.assertEqual(tu.parse_timestamp("bad", fallback_mtime=1700000000.0)[1], 1700000000.0)
        self.assertEqual(tu.parse_timestamp("bad", fallback_mtime=0.0), ("unknown", 0.0))
        self.assertEqual(tu.parse_timestamp("bad", fallback_mtime=True), ("unknown", 0.0))  # type: ignore[arg-type]

        aware_iso = "2026-12-10T10:00:00+05:30"
        expected_aware = datetime.fromisoformat(aware_iso).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        self.assertEqual(tu._parse_iso_timestamp(aware_iso)[0], expected_aware)
        self.assertEqual(tu._parse_iso_timestamp("2026-12-10T10:00:00")[0], "2026-12-10 10:00:00")
        self.assertIsNone(tu._parse_iso_timestamp("   "))
        self.assertIsNone(tu._parse_iso_timestamp(123))

        self.assertEqual(tu.format_size(1023), "1023 B")
        self.assertEqual(tu.format_size(1024), "1.0 KB")
        self.assertEqual(tu.format_size(1024 * 1024 - 1), "1024.0 KB")
        self.assertEqual(tu.format_size(1024 * 1024), "1.0 MB")
        self.assertEqual(tu.format_size(1024 * 1024 * 100), "100.0 MB")
        self.assertEqual(tu.normalize_project_label("/Users/alice/p", home_dir=None), "/Users/alice/p")
        self.assertEqual(tu.normalize_project_label("/Users/alice/", home_dir=Path("/Users/alice")), "~")
        self.assertEqual(tu.normalize_cursor_project_slug("Users-alice-p", home_dir=None), "~/.cursor/projects/Users-alice-p")
        self.assertEqual(tu.normalize_cursor_project_slug("Users-alice-", home_dir=Path("/Users/alice")), "~")
        self.assertEqual(tu.detect_project_name(Path("/other/a.md"), Path("/ws")), "other")
        self.assertEqual(tu.detect_project_name(Path("/ws/top.md"), Path("/ws")), "ws")
        self.assertEqual(tu.detect_project_name(Path("/ws/dev-tools/only.md"), Path("/ws")), "dev-tools")
        self.assertEqual(tu.detect_project_name(Path("/ws/dev-tools/sub/a.md"), Path("/ws")), "dev-tools/sub")
        self.assertEqual(tu.detect_project_name(Path("/ws/coralstay-software-factory/components/c.md"), Path("/ws")), "coralstay-software-factory")
        self.assertEqual(tu.detect_project_name(Path("/ws/coralstay-software-factory/components/comp/a.md"), Path("/ws")), "coralstay-software-factory/comp")

        u36 = "12345678-1234-1234-1234-1234567890ab"
        self.assertEqual(tu._shorten_path_segment(f"{u36}_{u36}", True), "12345678")
        self.assertEqual(tu._shorten_path_segment(f"{u36}_{u36}x", True), f"{u36}_{u36}x")
        self.assertEqual(tu._shorten_path_segment(u36, False), u36)
        self.assertTrue(tu.build_flat_filename("c", "global-claude", "a/b.md").startswith("c__global-claude__"))
        self.assertFalse(tu.build_flat_filename("c", "global-claude", "~/a/b.md").startswith("c__global-claude__"))
        exact_flat = tu.build_flat_filename("c", "workspace", "a/b.md", max_bytes=len("c__a__b.md"))
        self.assertEqual(exact_flat, "c__a__b.md")
        self.assertIn("~", tu.build_flat_filename("c", "workspace", "a/b.md", max_bytes=len("c__a__b.md") - 1))

    def test_text_utils_flat_filename_uuid_leaf_sha1_and_tiny_budget(self) -> None:
        tu = domain.text_utils
        uuid_token = "12345678-1234-1234-1234-1234567890ab"
        uuid_leaf_flat = tu.build_flat_filename("c", "workspace", f"proj/{uuid_token}/{uuid_token}")
        self.assertEqual(uuid_leaf_flat, f"c__proj__12345678__{uuid_token}")
        self.assertEqual(tu.build_flat_filename("c", "workspace", "a" * 237), "c__" + ("a" * 237))
        over_240 = tu.build_flat_filename("c", "workspace", "a" * 238)
        expected_over_sha = hashlib.sha1(("workspace:" + ("a" * 238)).encode()).hexdigest()[:8]
        self.assertLessEqual(len(over_240.encode("utf-8")), 240)
        self.assertTrue(over_240.endswith(f"~{expected_over_sha}"))

        rel_long = "a/" + ("long" * 20) + ".md"
        expected_sha8 = hashlib.sha1(f"workspace:{rel_long}".encode()).hexdigest()[:8]
        truncated_md = tu.build_flat_filename("c", "workspace", rel_long, max_bytes=30)
        self.assertLessEqual(len(truncated_md.encode("utf-8")), 30)
        self.assertTrue(truncated_md.endswith(f"~{expected_sha8}.md"))

        tiny_flat = tu.build_flat_filename("c", "workspace", rel_long, max_bytes=4)
        self.assertEqual(tiny_flat, f"~{expected_sha8}"[:4])
        self.assertEqual(len(tiny_flat.encode("utf-8")), 4)

    def test_markdown_encoding_splitting_packing_and_navigation(self) -> None:
        md = domain.markdown
        self.assertEqual(md.to_masked_file_uri("~"), "file:///Users/coralstay")
        self.assertEqual(md.to_masked_file_uri("~/a b#c.md"), "file:///Users/coralstay/a%20b%23c.md")
        self.assertEqual(md.to_masked_file_uri("/x/\x7f/\x80/한"), "file:///x/%7F/\x80/한")
        self.assertEqual(md.escape_md_table("a|b\nc\rd"), "a\\|b c d")
        self.assertEqual(md.wrap_markdown_code_block("plain", "python"), ["```python", "plain", "```"])
        self.assertEqual(md.wrap_markdown_code_block("a `` b", "text"), ["```text", "a `` b", "```"])
        self.assertEqual(md.wrap_markdown_code_block("a ``` b", "md"), ["````md", "a ``` b", "````"])
        self.assertEqual(md.wrap_markdown_code_block("a ```` b"), ["`````text", "a ```` b", "`````"])
        self.assertEqual(md.split_text_by_utf8_bytes("abcdef", 0), ["abcdef"])
        self.assertEqual(md.split_text_by_utf8_bytes("abcdef", -3), ["abcdef"])
        self.assertEqual(md.split_text_by_utf8_bytes("ab", 1), ["a", "b"])
        self.assertEqual(md.split_text_by_utf8_bytes("abcdef", 6), ["abcdef"])
        self.assertEqual(md.split_text_by_utf8_bytes("가나다라", 6), ["가나", "다라"])
        self.assertEqual(md.pack_sized_blocks([], 10), [])
        self.assertEqual(md.pack_sized_blocks([("a", 5), ("b", 5), ("c", 1)], 10), [["a", "b"], ["c"]])
        self.assertEqual(md.pack_sized_blocks([("big", 50), ("s1", 4), ("s2", 5), ("s3", 5)], 10), [["big"], ["s1", "s2"], ["s3"]])
        self.assertEqual(md.build_part_navigation_bar("[idx](./README.md)", ["only.md"], 1), "[idx](./README.md)")
        nav_1_of_2 = md.build_part_navigation_bar("[idx](./README.md)", ["p1.md", "p2.md"], 1)
        self.assertNotIn("← 이전 파트", nav_1_of_2)
        self.assertIn("**Part 1/2**", nav_1_of_2)
        self.assertIn("[다음 파트 →](./p2.md)", nav_1_of_2)
        nav_2_of_2 = md.build_part_navigation_bar("[idx](./README.md)", ["p1.md", "p2.md"], 2)
        self.assertIn("[← 이전 파트](./p1.md)", nav_2_of_2)
        self.assertNotIn("다음 파트 →", nav_2_of_2)


if __name__ == "__main__":
    unittest.main()
