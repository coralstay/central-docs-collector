# ---
# title: test_differential_quality.py
# description: 차분 테스트 4종(DF-1 HEAD 모놀리스·DF-2 Py3.9 vs Py3.14·DF-3 RFC 3986/1918 오라클·DF-4 SQLite WAL) 검증 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 리팩터링 이후 구 모놀리스 HEAD와의 바이트·구조 동치성, Python 3.9 vs 현재 Python 출력 일관성,
#   stdlib ipaddress/urllib 오라클 대비 RFC 1918·3986 준수, WAL 모드 SQLite 읽기 일관성을 독립 차분 스위트로 고정해
#   FF-06(Ce<=12·imports<=15) 및 SRP를 충족한다.
#   참고 도서: 리팩터링 2판 (Extract Module·동치 회귀), 레거시코드활용전략 (Characterization Test),
#   클린 소프트웨어 Ch.8 (SRP).
#   참고 표준: RFC 3986/3987/8089 (URI), RFC 1918 (사설 IPv4), Python 3.9 stdlib.
# [동작] git HEAD 스냅샷·보조 인터프리터·stdlib 오라클과 현재 패키지의 출력을 바이트·행 단위로 비교한다.
# [확인] python3 -B -m unittest -v test_differential_quality.py, /usr/bin/python3 -B -m unittest test_differential_quality.py,
#   arch-fitness.py --strict, ruff check, source-header lint --strict로 검증한다.
# [한계] DF-1은 git HEAD에 central-docs-collector.py가 존재하고 Python 3.11+일 때, DF-2는 /usr/bin/python3 존재 시 실행된다.
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import adapters, domain, models, pipeline

ENTRYPOINT_PATH = REPO_ROOT / "central-docs-collector.py"


def _snapshot_directory_bytes(root_dir: Path) -> dict[str, bytes]:
    snapshot: dict[str, bytes] = {}
    for file_path in sorted(root_dir.rglob("*")):
        if not file_path.is_file() or ".git" in file_path.parts:
            continue
        rel_path = file_path.relative_to(root_dir).as_posix()
        raw_bytes = file_path.read_bytes()
        if rel_path == "MANIFEST.json":
            parsed = json.loads(raw_bytes.decode("utf-8"))
            parsed.pop("generated_at", None)
            raw_bytes = json.dumps(parsed, ensure_ascii=False, sort_keys=True).encode("utf-8")
        elif file_path.suffix == ".md":
            kept_lines = [
                line for line in raw_bytes.decode("utf-8").splitlines()
                if not domain.config.GENERATED_TS_LINE_RE.match(line)
            ]
            raw_bytes = "\n".join(kept_lines).encode("utf-8")
        snapshot[rel_path] = raw_bytes
    return snapshot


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


def _is_expected_rfc1918_redaction(ip_obj: ipaddress.IPv4Address, octets: list[int], suffix: str) -> bool:
    """RFC 1918 비-CIDR 사설 IPv4 마스킹 기대 여부를 반환한다."""
    if suffix == "/24" or not ip_obj.is_private or ip_obj.is_loopback:
        return False
    first, second = octets[0], octets[1]
    return first == 10 or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168)


class TestDifferentialOracles(unittest.TestCase):  # ---- 1
    """구 모놀리스 HEAD, Py3.9 vs Py3.14, RFC 3986/1918 stdlib 오라클, WAL SQLite 차분 검증."""

    def test_df1_refactored_vs_git_head_monolith(self) -> None:
        if sys.version_info < (3, 11):
            self.skipTest("HEAD 구 모놀리스는 datetime.UTC 의존(EC-18)으로 Python 3.11+에서만 로드 가능")
        git_show = subprocess.run(["git", "show", "HEAD:central-docs-collector.py"], cwd=REPO_ROOT, capture_output=True, text=True, check=False)
        if git_show.returncode != 0:
            self.skipTest("HEAD:central-docs-collector.py 를 불러올 수 없음")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            head_script = root / "legacy_head_collector.py"
            head_script.write_text(git_show.stdout, encoding="utf-8")
            workspace_dir, target = root / "workspace", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            (workspace_dir / "beta-lib" / "docs" / "architecture.rst").unlink()

            no_redaction = root / "no_redaction.json"
            no_redaction.write_text('{"rules": []}\n', encoding="utf-8")
            isolated_env = {"CENTRAL_DOCS_REDACTION_FILE": str(no_redaction), "XDG_CONFIG_HOME": str(root / "empty_xdg")}
            spec = importlib.util.spec_from_file_location("legacy_head_collector", head_script)
            assert spec is not None and spec.loader is not None
            legacy_mod = importlib.util.module_from_spec(spec)
            sys.modules["legacy_head_collector"] = legacy_mod
            with mock.patch.dict(os.environ, isolated_env, clear=False):
                try:
                    spec.loader.exec_module(legacy_mod)
                    legacy_mod.REDACTION_CONFIG_PATH = no_redaction
                    legacy_mod.collect_all(workspace_dir, target, include_global=False, sanitize=True)
                finally:
                    sys.modules.pop("legacy_head_collector", None)
                head_manifest = json.loads((target / "MANIFEST.json").read_text(encoding="utf-8"))
                head_docs = {
                    name: domain.config.GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", (target / name).read_text(encoding="utf-8"))
                    for name in ("INDEX.md", "DECISIONS_INDEX.md", "PROMPT_HIERARCHY.md")
                }
                shutil.rmtree(target)
                pipeline.CollectCommand(workspace_dir, target, options=models.CollectOptions(include_global=False, sanitize=True)).execute()
                new_manifest = json.loads((target / "MANIFEST.json").read_text(encoding="utf-8"))
                self.assertEqual(head_manifest["total_count"], new_manifest["total_count"])
                self.assertEqual(
                    [(i["flat_filename"], i["sha256"]) for i in head_manifest["items"]],
                    [(i["flat_filename"], i["sha256"]) for i in new_manifest["items"]],
                )
                for name, head_text in head_docs.items():
                    new_text = domain.config.GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", (target / name).read_text(encoding="utf-8"))
                    self.assertEqual(head_text, new_text, f"{name} mismatch vs HEAD")

    def test_df2_python39_vs_current_python_subprocess_parity(self) -> None:
        py39 = Path("/usr/bin/python3")
        if not py39.is_file() or py39.resolve() == Path(sys.executable).resolve():
            self.skipTest("비교할 보조 /usr/bin/python3 환경이 없음")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            isolated_home = root / "home"
            workspace_dir, target = isolated_home / "workspace", isolated_home / "central-docs"
            _create_sample_workspace(workspace_dir)
            isolated_env = dict(os.environ)
            isolated_env.pop("CENTRAL_DOCS_REDACTION_FILE", None)
            isolated_env["HOME"] = str(isolated_home)
            isolated_env["XDG_CONFIG_HOME"] = str(isolated_home / ".config")
            isolated_env["XDG_STATE_HOME"] = str(isolated_home / ".local" / "state")
            snapshots: list[dict[str, bytes]] = []
            for executable in (str(py39), sys.executable):
                if target.exists():
                    shutil.rmtree(target)
                completed = subprocess.run(
                    [executable, "-B", str(ENTRYPOINT_PATH), "--skip-test", "--no-global", "-w", str(workspace_dir), "-t", str(target)],
                    capture_output=True, text=True, check=False, env=isolated_env, stdin=subprocess.DEVNULL, timeout=30,
                )
                self.assertEqual(completed.returncode, 0, f"{executable} failed: {completed.stderr}")
                snapshots.append(_snapshot_directory_bytes(target))
            self.assertEqual(snapshots[0], snapshots[1])

    def test_df3_uri_encoding_and_rfc1918_ipaddress_oracles(self) -> None:
        uri = domain.markdown.to_masked_file_uri("/Users/alice/a#b?c%d;e (1)[2]/한글.md", home_dir=Path("/Users/alice"))
        self.assertTrue(uri.startswith("file:///Users/coralstay/"), f"unexpected uri: {uri}")
        for forbidden in ("#", "?", " ", "(", ")", "[", "]", ";"):
            self.assertNotIn(forbidden, uri)
        self.assertIn(quote("a#b?c%d;e (1)[2]", safe="/:@-._~"), uri)
        self.assertIn("한글.md", uri)

        rng = random.Random(1918)
        for _ in range(600):
            octets = [rng.choice([10, 127, 172, 192, 8, 1, 168, rng.randint(0, 255)]) for _ in range(4)]
            ip_str = ".".join(str(octet) for octet in octets)
            ip_obj = ipaddress.IPv4Address(ip_str)
            suffix = rng.choice(["", ".", ":8080", "/24", ","])
            cleaned = domain.redaction.sanitize_public_text(f"host={ip_str}{suffix} end")
            if _is_expected_rfc1918_redaction(ip_obj, octets, suffix):
                self.assertNotIn(ip_str, cleaned, f"RFC1918 IP leaked: {ip_str}{suffix}")
            else:
                self.assertIn(ip_str, cleaned, f"Non-RFC1918 IP over-redacted: {ip_str}{suffix}")

    def test_df4_sqlite_wal_readonly_sees_uncheckpointed_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "wal_test.db"
            writer = sqlite3.connect(str(db_path))
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("CREATE TABLE prompts (id INTEGER PRIMARY KEY, body TEXT)")
                writer.execute("INSERT INTO prompts VALUES (1, 'committed-before-wal')")
                writer.commit()
                writer.execute("INSERT INTO prompts VALUES (2, 'in-wal-uncheckpointed')")
                writer.commit()

                via_port = adapters.io_adapters.read_sqlite_readonly(db_path, "SELECT id, body FROM prompts ORDER BY id")
                direct = sqlite3.connect(f"file:{quote(str(db_path))}?mode=ro", uri=True)
                try:
                    via_oracle = direct.execute("SELECT id, body FROM prompts ORDER BY id").fetchall()
                finally:
                    direct.close()
                self.assertEqual(via_port, via_oracle)
                self.assertEqual(len(via_port), 2)
            finally:
                writer.close()


if __name__ == "__main__":
    unittest.main()


# ======== 노트 ========
# 1 차분 오라클 검증
#   설명: 리팩터링 전 HEAD 모놀리스, /usr/bin/python3(3.9), stdlib ipaddress/urllib/sqlite3 오라클과 현재 코드를 교차 비교한다.
#   관련: 레거시코드활용전략 (Characterization Test), RFC 1918, RFC 3986
#   개념: 차분 테스트(Differential Testing), 특성화 테스트(Characterization Test)
