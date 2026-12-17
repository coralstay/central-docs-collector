# ---
# title: test_properties_central_docs_collector.py
# description: central-docs-collector.py의 멱등성·결정성·경계 안전성 불변식을 검증하는 프로퍼티 기반 테스트 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 고정된 예시 단위 테스트만으로는 임의 유니코드·공백·특수문자·충돌 경로·탐색 순서 조합에서
#   발생하는 멱등성 붕괴, 비결정적 출력, 파일명 길이 초과, 크래시 결함을 충분히 잡기 어렵다.
# [동작] Hypothesis가 설치된 환경에서는 @given 전략으로, 순수 stdlib unittest 환경에서는 시드 고정
#   무작위 생성기(100회 이상)로 동일한 불변식(바이트 멱등성, 탐색 순서 무관 결정성, 정화 고정점,
#   *.bak·시크릿 차단, 임의 경계 입력 무크래시)을 검증한다.
# [확인] python3 -m unittest (stdlib 폴백) 및 PYTHONPATH=... pytest -p no:cacheprovider (Hypothesis 활성)
#   양쪽 실행 통과와 source-header lint --strict, ruff check로 검증한다.
# [한계] 실제 시스템 홈 디렉터리(~/.claude, ~/githubs)를 직접 변형하지 않으며 모든 파일시스템 테스트는
#   격리된 TemporaryDirectory 내부에서 실행한다.
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import sys
import tempfile
import unicodedata
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

UTC = timezone.utc

try:
    from hypothesis import given, settings
    from hypothesis import strategies as hypothesis_strategies

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

MODULE_PATH = Path(__file__).resolve().parent / "central-docs-collector.py"
if "central_docs_collector" in sys.modules:
    collector = sys.modules["central_docs_collector"]
else:
    _spec = importlib.util.spec_from_file_location("central_docs_collector", MODULE_PATH)
    assert _spec is not None and _spec.loader is not None
    collector = importlib.util.module_from_spec(_spec)
    sys.modules["central_docs_collector"] = collector
    _spec.loader.exec_module(collector)

# 프로퍼티 테스트에서 사용하는 안전한 세그먼트·문자 풀 (macOS APFS 호환)
_REPO_POOL = ("alpha", "beta-svc", "한글저장소", "my repo", "dev-tools/sub-cli", "freeride/track-1")
_SUBDIR_POOL = ("", "docs", "design", "backlog/decisions", "backlog/tasks", ".github/workflows", "tips", "skills")
_SAFE_NAME_CHARS = "abcdeXYZ0123_- ()[]+#&~가나다라마설계결정日本語éü"
_EXT_POOL = (".md", ".yml", ".json", ".toml", ".txt")
_SECRET_SAMPLE_POOL = (
    "010-1234-5678",
    "950101-1234567",
    "private.person@gmail.com",
    "AKIAIOSFODNN7EXAMPLE",
    "https://user:pass123@example.org/db",
    "https://drive.google.com/file/d/1aBcDeFgHiJkLmNoPqRsTuVwXyZ/view",
    "192.168.10.42",
    "4a:8b:97:99:1c:20",
    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef123456",
)
_STDLIB_ITERATIONS = 100


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for p in sorted(root.rglob("*"), key=lambda x: (collector._nfc(str(x)), str(x))):
        if ".git" in p.parts:
            continue
        if p.is_file():
            snap[collector._nfc(p.relative_to(root).as_posix())] = p.read_bytes()
    return snap


def _sanitize_fs_segment(raw: str, fallback: str = "item") -> str:
    cleaned = "".join(ch for ch in raw if ch not in {"/", "\\", "\x00", "\n", "\r"} and ord(ch) >= 32)
    cleaned = cleaned.strip(". ")
    if not cleaned or cleaned in {".", ".."} or cleaned.startswith(("._", ".DS_Store")):
        return fallback
    if cleaned.lower().endswith(".bak") or ".bak." in cleaned.lower():
        cleaned = f"safe_{cleaned.replace('.', '_')}"
    encoded = cleaned.encode("utf-8")[:48].decode("utf-8", errors="ignore").strip(". ")
    return encoded or fallback


def _materialize_workspace(
    workspace_dir: Path,
    entries: list[tuple[str, str, str, str, str, bool]],
    chaos: bool = False,
) -> None:
    """
    entries: (repo, subdir, stem, ext, content, use_nfd)
    APFS 대소문자 비구분 충돌을 피하기 위해 생성 시 소문자 NFC 경로를 추적한다.
    """
    created_lower: set[str] = set()
    for entry_index, (repo, subdir, stem, ext, content, use_nfd) in enumerate(entries):
        safe_stem = _sanitize_fs_segment(stem, fallback=f"doc_{entry_index}")
        fname = f"{safe_stem}{ext}"
        if use_nfd:
            fname = unicodedata.normalize("NFD", fname)
        rel_parts = [p for p in (repo, subdir, fname) if p]
        rel_posix = "/".join(rel_parts)
        key = collector._nfc(rel_posix).lower()
        if key in created_lower:
            continue
        created_lower.add(key)
        fpath = workspace_dir / Path(*rel_parts)
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")

    if chaos:
        # 빈 파일, *.bak 파일·폴더, 깨진 심볼릭 링크, 자기참조 링크, 비-UTF8 바이너리 .md 주입
        chaos_dir = workspace_dir / "chaos-repo"
        chaos_dir.mkdir(parents=True, exist_ok=True)
        (chaos_dir / "empty.md").write_text("", encoding="utf-8")
        (chaos_dir / "README.md.bak").write_text("# must be ignored\n", encoding="utf-8")
        (chaos_dir / "notes.bak.md").write_text("# must be ignored 2\n", encoding="utf-8")
        bak_dir = chaos_dir / "archive.bak"
        bak_dir.mkdir(exist_ok=True)
        (bak_dir / "README.md").write_text("# inside bak dir\n", encoding="utf-8")
        (chaos_dir / "binary.md").write_bytes(b"\xff\xfe\x00\x81\x82binary-payload")
        (chaos_dir / "broken.json").write_text("{not valid json", encoding="utf-8")
        dangling = chaos_dir / "dangling-link.md"
        if not dangling.is_symlink():
            dangling.symlink_to("/nonexistent/pbt/target.md")
        loop1 = chaos_dir / "loop1.md"
        loop2 = chaos_dir / "loop2.md"
        if not loop1.is_symlink():
            loop1.symlink_to(loop2)
        if not loop2.is_symlink():
            loop2.symlink_to(loop1)


# ==============================================================================
# 핵심 불변식 검증 함수 (Hypothesis / stdlib 폴백 공용)
# ==============================================================================


def _check_pure_utilities_invariants(
    category: str,
    origin_scope: str,
    display_rel_path: str,
    max_bytes: int,
    raw_text: str,
) -> None:
    flat = collector.build_flat_filename(category, origin_scope, display_rel_path, max_bytes=max_bytes)
    assert isinstance(flat, str)
    assert len(flat.encode("utf-8")) <= max_bytes, f"Exceeded max_bytes={max_bytes}: {len(flat.encode('utf-8'))}"
    assert "/" not in flat
    assert "\x00" not in flat
    assert "\n" not in flat
    assert "\r" not in flat

    # NFD / NFC 입력 정규화 일관성
    flat_nfc = collector.build_flat_filename(
        category, origin_scope, unicodedata.normalize("NFC", display_rel_path), max_bytes=max_bytes
    )
    flat_nfd = collector.build_flat_filename(
        category, origin_scope, unicodedata.normalize("NFD", display_rel_path), max_bytes=max_bytes
    )
    assert flat_nfc == flat_nfd

    # 마크다운 테이블 이스케이프 안전성
    escaped = collector._escape_md_table(raw_text)
    assert "\n" not in escaped
    assert "\r" not in escaped
    assert re.search(r"(?<!\\)\|", escaped) is None

    # 코드블록 동적 펜스 불변식
    wrapped = collector._wrap_markdown_code_block(raw_text, "text")
    assert len(wrapped) == 3
    open_ticks = len(wrapped[0]) - len("text")
    close_ticks = len(wrapped[2])
    assert open_ticks == close_ticks >= 3
    max_inner = max((len(m.group(0)) for m in collector.BACKTICK_RUN_RE.finditer(raw_text)), default=0)
    assert open_ticks > max_inner

    # file:// URI 안전성
    uri = collector._to_file_uri("/repo/" + display_rel_path.replace("\x00", ""))
    assert uri.startswith("file://")
    for forbidden in (" ", "(", ")", "[", "]", "\n", "\r"):
        assert forbidden not in uri


def _check_sanitize_idempotency(text: str, injected_secret: str = "") -> None:
    stats1: dict[str, int] = {}
    once = collector.sanitize_public_text(text, stats=stats1)
    if injected_secret:
        assert injected_secret not in once, f"injected secret leaked: {injected_secret!r} in {once!r}"
        assert sum(stats1.values()) >= 1, f"expected redaction stats for {injected_secret!r}, got {stats1}"
    stats2: dict[str, int] = {}
    twice = collector.sanitize_public_text(once, stats=stats2)
    assert twice == once, f"sanitize_public_text is not idempotent: {once!r} != {twice!r}"
    assert stats2 == {}, f"second sanitization pass mutated stats: {stats2}"


def _check_bak_and_secret_blocking(parent_parts: list[str], stem: str, variant: str) -> None:
    safe_parents = [_sanitize_fs_segment(p, "dir") for p in parent_parts]
    safe_stem = _sanitize_fs_segment(stem, "doc")
    if variant == "dot_bak":
        path = Path("/", *safe_parents, f"{safe_stem}.md.bak")
    elif variant == "dot_bak_upper":
        path = Path("/", *safe_parents, f"{safe_stem}.MD.BAK")
    elif variant == "bak_mid":
        path = Path("/", *safe_parents, f"{safe_stem}.bak.md")
    elif variant == "bak_dir":
        path = Path("/", *safe_parents, f"{safe_stem}.bak", "README.md")
    elif variant == "env_secret":
        path = Path("/", *safe_parents, f".env.{safe_stem}")
    elif variant == "key_suffix":
        path = Path("/", *safe_parents, f"{safe_stem}.pem")
    else:
        path = Path("/", *safe_parents, f"{safe_stem}-oauth-token")

    assert collector.is_secret_or_blocked(path), f"Expected blocked path: {path}"
    nfd_path = Path(*(unicodedata.normalize("NFD", part) for part in path.parts))
    assert collector.is_secret_or_blocked(nfd_path), f"Expected blocked NFD path: {nfd_path}"


def _write_mock_claude_history(mock_claude: Path, workspace_dir: Path, prompt_texts: list[str]) -> None:
    mock_claude.mkdir()
    hist_lines = [
        json.dumps(
            {
                "display": ptxt,
                "timestamp": 1791200000000 + (i * 5000),
                "project": str(workspace_dir / "alpha"),
                "sessionId": f"pbt-sess-{i}",
            },
            ensure_ascii=False,
        )
        for i, ptxt in enumerate(prompt_texts)
    ]
    (mock_claude / "history.jsonl").write_text("\n".join(hist_lines) + "\n", encoding="utf-8")


def _assert_manifest_integrity(target: Path, manifest_path: Path, expected_count: int) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["total_count"] == expected_count
    for item in manifest["items"]:
        fpath = target / item["flat_filename"]
        assert fpath.is_file()
        assert len(item["flat_filename"].encode("utf-8")) <= collector.MAX_FLAT_FILENAME_BYTES
        assert hashlib.sha256(fpath.read_bytes()).hexdigest()[:16] == item["sha256"]


def _check_workspace_collect_idempotency(
    entries: list[tuple[str, str, str, str, str, bool]],
    prompt_texts: list[str],
) -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        workspace_dir = root / "githubs"
        target = root / "central-docs"
        workspace_dir.mkdir()
        _materialize_workspace(workspace_dir, entries, chaos=True)

        # 공백 vs 언더스코어 충돌 쌍을 항상 포함시켜 충돌 해소 멱등성도 함께 검증
        (workspace_dir / "alpha" / "docs").mkdir(parents=True, exist_ok=True)
        (workspace_dir / "alpha" / "docs" / "same name.md").write_text("# Space doc\n", encoding="utf-8")
        (workspace_dir / "alpha" / "docs" / "same_name.md").write_text("# Underscore doc\n", encoding="utf-8")

        include_global = bool(prompt_texts)
        mock_claude = root / ".claude"
        empty = root / ".empty"
        empty.mkdir()
        if include_global:
            _write_mock_claude_history(mock_claude, workspace_dir, prompt_texts)

        t1 = datetime(2026, 12, 11, 14, 0, 0, tzinfo=UTC)
        t2 = t1 + timedelta(minutes=2, seconds=5)

        class _SteppedDateTime(datetime):
            current = t1

            @classmethod
            def now(cls, tz=None):
                return cls.current if tz is None else cls.current.astimezone(tz)

        with contextlib.ExitStack() as patch_stack:
            patch_stack.enter_context(mock.patch.object(collector, "CLAUDE_HOME", mock_claude))
            patch_stack.enter_context(mock.patch.object(collector, "GEMINI_HOME", empty))
            patch_stack.enter_context(mock.patch.object(collector, "CODEX_HOME", empty))
            patch_stack.enter_context(mock.patch.object(collector, "CURSOR_HOME", empty))
            patch_stack.enter_context(mock.patch.object(collector, "datetime", _SteppedDateTime))
            items1, p1, _, manifest_path = collector.collect_all(
                workspace_dir, target, include_global=include_global, sanitize=True
            )
            snap1 = _snapshot_tree(target)
            _SteppedDateTime.current = t2
            items2, p2, _, _ = collector.collect_all(
                workspace_dir, target, include_global=include_global, sanitize=True
            )
            snap2 = _snapshot_tree(target)

        assert snap1 == snap2, f"Non-idempotent files: {[k for k in set(snap1) | set(snap2) if snap1.get(k) != snap2.get(k)]}"
        assert len(items1) == len(items2) and p1 == p2
        assert not any(".cdc_tmp_" in k or ".bak" in k for k in snap2)
        _assert_manifest_integrity(target, manifest_path, len(items2))


def _check_workspace_order_determinism(
    entries: list[tuple[str, str, str, str, str, bool]],
    seed_a: int,
    seed_b: int,
) -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        workspace_dir = root / "githubs"
        workspace_dir.mkdir()
        _materialize_workspace(workspace_dir, entries, chaos=True)
        (workspace_dir / "alpha" / "docs").mkdir(parents=True, exist_ok=True)
        (workspace_dir / "alpha" / "docs" / "collide file.md").write_text("# Space\n", encoding="utf-8")
        (workspace_dir / "alpha" / "docs" / "collide_file.md").write_text("# Underscore\n", encoding="utf-8")

        fixed_now = datetime(2026, 12, 11, 15, 30, 0, tzinfo=UTC)

        class _FrozenDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is None else fixed_now.astimezone(tz)

        real_walk = os.walk

        def _make_walk(seed: int):
            rng = random.Random(seed)

            def _walk(top, *args, **kwargs):
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
                    rng.shuffle(dirnames)
                    rng.shuffle(filenames)
                    yield dirpath, dirnames, filenames

            return _walk

        target_a = root / "target-a"
        target_b = root / "target-b"
        with mock.patch.object(collector, "datetime", _FrozenDateTime):
            with mock.patch.object(collector.os, "walk", side_effect=_make_walk(seed_a)):
                items_a, _, _, _ = collector.collect_all(workspace_dir, target_a, include_global=False, sanitize=True)
            with mock.patch.object(collector.os, "walk", side_effect=_make_walk(seed_b)):
                items_b, _, _, _ = collector.collect_all(workspace_dir, target_b, include_global=False, sanitize=True)

        assert [i.flat_filename for i in items_a] == [i.flat_filename for i in items_b]
        assert [i.sha256 for i in items_a] == [i.sha256 for i in items_b]

        snap_a = _snapshot_tree(target_a)
        snap_b = _snapshot_tree(target_b)
        assert set(snap_a.keys()) == set(snap_b.keys())
        for rel in snap_a:
            ba = snap_a[rel].replace(str(target_a).encode(), b"<T>").replace(str(target_a.resolve()).encode(), b"<T>")
            bb = snap_b[rel].replace(str(target_b).encode(), b"<T>").replace(str(target_b.resolve()).encode(), b"<T>")
            assert ba == bb, f"Traversal-order-dependent output in {rel}"


def _check_chaotic_safety_no_crash(
    entries: list[tuple[str, str, str, str, str, bool]],
    search_keyword: str,
) -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        workspace_dir = root / "githubs"
        target = root / "central-docs"
        workspace_dir.mkdir()
        _materialize_workspace(workspace_dir, entries, chaos=True)

        items, _, index_path, manifest_path = collector.collect_all(
            workspace_dir, target, include_global=False, sanitize=True
        )
        assert index_path.is_file()
        assert manifest_path.is_file()
        for it in items:
            assert len(it.flat_filename.encode("utf-8")) <= collector.MAX_FLAT_FILENAME_BYTES

        output_buffer = io.StringIO()
        with contextlib.redirect_stdout(output_buffer):
            collector.run_keyword_search(target, search_keyword)


# ==============================================================================
# Hypothesis 전략 정의 (설치된 환경에서만 활성)
# ==============================================================================

if HAS_HYPOTHESIS:
    _ENTRY_STRATEGY = hypothesis_strategies.tuples(
        hypothesis_strategies.sampled_from(_REPO_POOL),
        hypothesis_strategies.sampled_from(_SUBDIR_POOL),
        hypothesis_strategies.text(alphabet=_SAFE_NAME_CHARS, min_size=1, max_size=24),
        hypothesis_strategies.sampled_from(_EXT_POOL),
        hypothesis_strategies.one_of(
            hypothesis_strategies.just(""),
            hypothesis_strategies.text(min_size=1, max_size=120),
            hypothesis_strategies.sampled_from(_SECRET_SAMPLE_POOL).map(lambda s: f"# Doc\nValue: {s}\n"),
        ),
        hypothesis_strategies.booleans(),
    )
    _ENTRIES_LIST_STRATEGY = hypothesis_strategies.lists(_ENTRY_STRATEGY, min_size=1, max_size=8)
    _PROMPT_STRATEGY = hypothesis_strategies.one_of(
        hypothesis_strategies.text(min_size=1, max_size=80),
        hypothesis_strategies.sampled_from(_SECRET_SAMPLE_POOL).map(lambda s: f"프롬프트 검증 {s} 끝"),
    )


def _gen_random_entries(rng: random.Random) -> list[tuple[str, str, str, str, str, bool]]:
    entry_count = rng.randint(1, 7)
    out: list[tuple[str, str, str, str, str, bool]] = []
    for _ in range(entry_count):
        repo = rng.choice(_REPO_POOL)
        subdir = rng.choice(_SUBDIR_POOL)
        stem_len = rng.randint(1, 20)
        stem = "".join(rng.choice(_SAFE_NAME_CHARS) for _ in range(stem_len))
        ext = rng.choice(_EXT_POOL)
        choice = rng.randint(0, 3)
        if choice == 0:
            content = ""
        elif choice == 1:
            content = f"# Title\nSecret: {rng.choice(_SECRET_SAMPLE_POOL)}\n"
        else:
            body_len = rng.randint(1, 80)
            content = "".join(rng.choice(_SAFE_NAME_CHARS + "\n|`'\"\\") for _ in range(body_len))
        use_nfd = rng.choice((False, True))
        out.append((repo, subdir, stem, ext, content, use_nfd))
    return out


class TestCentralDocsPropertyBased(unittest.TestCase):
    """Hypothesis 활성 + stdlib 시드 무작위 폴백 이중 호환 프로퍼티 테스트"""

    if HAS_HYPOTHESIS:

        @settings(max_examples=120, deadline=None, database=None)
        @given(
            category=hypothesis_strategies.sampled_from(tuple(collector.CATEGORY_META.keys())),
            origin_scope=hypothesis_strategies.sampled_from(("workspace", "global-claude", "global-antigravity")),
            display_rel_path=hypothesis_strategies.text(min_size=0, max_size=320),
            max_bytes=hypothesis_strategies.integers(min_value=24, max_value=240),
            raw_text=hypothesis_strategies.text(min_size=0, max_size=200),
        )
        def test_property_pure_utilities_bounds_and_safety(
            self,
            category: str,
            origin_scope: str,
            display_rel_path: str,
            max_bytes: int,
            raw_text: str,
        ) -> None:
            _check_pure_utilities_invariants(category, origin_scope, display_rel_path, max_bytes, raw_text)

        @settings(max_examples=120, deadline=None, database=None)
        @given(
            prefix=hypothesis_strategies.text(min_size=0, max_size=60),
            token=hypothesis_strategies.one_of(
                hypothesis_strategies.just(""), hypothesis_strategies.sampled_from(_SECRET_SAMPLE_POOL)
            ),
            suffix=hypothesis_strategies.text(min_size=0, max_size=60),
        )
        def test_property_sanitize_public_text_idempotent(
            self, prefix: str, token: str, suffix: str
        ) -> None:
            _check_sanitize_idempotency(f"{prefix} {token} {suffix}", injected_secret=token)

        @settings(max_examples=120, deadline=None, database=None)
        @given(
            parent_parts=hypothesis_strategies.lists(
                hypothesis_strategies.text(alphabet=_SAFE_NAME_CHARS, min_size=1, max_size=16), min_size=0, max_size=4
            ),
            stem=hypothesis_strategies.text(alphabet=_SAFE_NAME_CHARS, min_size=1, max_size=20),
            variant=hypothesis_strategies.sampled_from(
                ("dot_bak", "dot_bak_upper", "bak_mid", "bak_dir", "env_secret", "key_suffix", "oauth")
            ),
        )
        def test_property_bak_and_secret_paths_always_blocked(
            self, parent_parts: list[str], stem: str, variant: str
        ) -> None:
            _check_bak_and_secret_blocking(parent_parts, stem, variant)

        @settings(max_examples=35, deadline=None, database=None)
        @given(
            entries=_ENTRIES_LIST_STRATEGY,
            prompt_texts=hypothesis_strategies.lists(_PROMPT_STRATEGY, min_size=0, max_size=3),
        )
        def test_property_collect_all_byte_idempotency(
            self,
            entries: list[tuple[str, str, str, str, str, bool]],
            prompt_texts: list[str],
        ) -> None:
            _check_workspace_collect_idempotency(entries, prompt_texts)

        @settings(max_examples=35, deadline=None, database=None)
        @given(
            entries=_ENTRIES_LIST_STRATEGY,
            seed_a=hypothesis_strategies.integers(min_value=0, max_value=10000),
            seed_b=hypothesis_strategies.integers(min_value=0, max_value=10000),
        )
        def test_property_collect_all_order_determinism(
            self,
            entries: list[tuple[str, str, str, str, str, bool]],
            seed_a: int,
            seed_b: int,
        ) -> None:
            _check_workspace_order_determinism(entries, seed_a, seed_b)

        @settings(max_examples=35, deadline=None, database=None)
        @given(
            entries=_ENTRIES_LIST_STRATEGY,
            search_keyword=hypothesis_strategies.text(min_size=0, max_size=40),
        )
        def test_property_collect_and_search_never_crash(
            self,
            entries: list[tuple[str, str, str, str, str, bool]],
            search_keyword: str,
        ) -> None:
            _check_chaotic_safety_no_crash(entries, search_keyword)

    else:

        def test_property_pure_utilities_bounds_and_safety(self) -> None:
            rng = random.Random(20261211)
            cats = tuple(collector.CATEGORY_META.keys())
            scopes = ("workspace", "global-claude", "global-antigravity")
            pool = _SAFE_NAME_CHARS + "/\n\r\x00`|.:'\"\\"
            for _ in range(_STDLIB_ITERATIONS):
                rel = "".join(rng.choice(pool) for _ in range(rng.randint(0, 280)))
                raw = "".join(rng.choice(pool) for _ in range(rng.randint(0, 160)))
                _check_pure_utilities_invariants(
                    rng.choice(cats), rng.choice(scopes), rel, rng.randint(24, 240), raw
                )

        def test_property_sanitize_public_text_idempotent(self) -> None:
            rng = random.Random(20261212)
            pool = _SAFE_NAME_CHARS + " \n\t:@/.-_"
            for _ in range(_STDLIB_ITERATIONS):
                prefix = "".join(rng.choice(pool) for _ in range(rng.randint(0, 40)))
                token = rng.choice(("", *_SECRET_SAMPLE_POOL))
                suffix = "".join(rng.choice(pool) for _ in range(rng.randint(0, 40)))
                _check_sanitize_idempotency(f"{prefix} {token} {suffix}", injected_secret=token)

        def test_property_bak_and_secret_paths_always_blocked(self) -> None:
            rng = random.Random(20261213)
            variants = ("dot_bak", "dot_bak_upper", "bak_mid", "bak_dir", "env_secret", "key_suffix", "oauth")
            for _ in range(_STDLIB_ITERATIONS):
                parents = [
                    "".join(rng.choice(_SAFE_NAME_CHARS) for _ in range(rng.randint(1, 12)))
                    for _ in range(rng.randint(0, 4))
                ]
                stem = "".join(rng.choice(_SAFE_NAME_CHARS) for _ in range(rng.randint(1, 16)))
                _check_bak_and_secret_blocking(parents, stem, rng.choice(variants))

        def test_property_collect_all_byte_idempotency(self) -> None:
            rng = random.Random(20261214)
            for i in range(_STDLIB_ITERATIONS):
                entries = _gen_random_entries(rng)
                prompts = (
                    [f"검증 프롬프트 {i} {rng.choice(_SECRET_SAMPLE_POOL)}"]
                    if i % 3 == 0
                    else []
                )
                _check_workspace_collect_idempotency(entries, prompts)

        def test_property_collect_all_order_determinism(self) -> None:
            rng = random.Random(20261215)
            for _ in range(_STDLIB_ITERATIONS):
                entries = _gen_random_entries(rng)
                _check_workspace_order_determinism(entries, rng.randint(0, 10000), rng.randint(0, 10000))

        def test_property_collect_and_search_never_crash(self) -> None:
            rng = random.Random(20261216)
            pool = _SAFE_NAME_CHARS + "|`\n"
            for _ in range(_STDLIB_ITERATIONS):
                entries = _gen_random_entries(rng)
                kw = "".join(rng.choice(pool) for _ in range(rng.randint(0, 24)))
                _check_chaotic_safety_no_crash(entries, kw)


if __name__ == "__main__":
    unittest.main()
