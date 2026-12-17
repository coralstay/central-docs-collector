# ---
# title: test_unit_security_and_io.py
# description: 보안·파일시스템·정화·정리·동기화·레퍼런스·락·XDG·어댑터·런타임 경계값 및 변이 킬러 단위 테스트 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 통합 테스트만으로는 filesystem(31.96%), references(37.50%), cleanup(42.11%), env_paths(44.83%),
#   syncer(51.35%), locking(62.50%), redaction(66.44%), path_security(68.29%), io_adapters(78.12%)의 핵심 보안·
#   원자성·경계값 변이(O_NOFOLLOW, SHA-256 오라클, 64KB 청크 비교, UTF-16/32 BOM, chmod 0700/0600, XDG 절대경로)가
#   생존하는 결함을 근본적으로 차단하기 위해 빠른 결정적 단위 오라클을 구축한다.
#   참고 도서: 유닛 테스팅 단위 테스트 Ch.4-5 (회귀 방지·비자명 오라클), 테스트 주도 개발 (반증 가능한 단언),
#   레거시코드활용전략 (I/O 경계 특성화 테스트), Code Complete 2 Ch.8 (방어적 경계).
#   참고 표준: Papadakis et al. (2019) Mutation Testing Advances (DOI: 10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021 (BVA·Decision Table), ISTQB CTFL v4.0.1 Ch.4, RFC 8259 §8.1,
#   Freedesktop XDG Base Directory Specification, MITRE CWE-59/CWE-61/CWE-200.
# [동작] 각 L1/L2/L3 보안·I/O 모듈을 독립된 TemporaryDirectory에서 직접 호출해 3-값 경계, 권한 비트,
#   인코딩 BOM/CP949/JSONL 스트리밍, 심링크 시크릿 차단, 레거시 정리, 락 타임아웃을 단언한다.
# [확인] python3 -B -m unittest -v test_unit_security_and_io.py, mut-audit.py --min-score 85,
#   ruff check, source-header lint --strict로 검증한다.
# [한계] 실제 시스템 홈 디렉터리나 외부 저장소를 건드리지 않으며 모든 파일·락·SQLite는 임시 경로에서 실행된다.
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import adapters, cleanup, domain, models, syncer
from collector.writers import references


class TestFilesystemUnitGuards(unittest.TestCase):
    """collector/filesystem.py 원자성·O_NOFOLLOW·64KB 스트리밍·BOM/CP949/JSON/JSONL 단위 오라클."""

    def test_open_read_binary_nofollow_blocks_symlink_and_allows_when_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            real_file = root / "real.txt"
            real_file.write_bytes(b"secret-bytes")
            link_file = root / "link.txt"
            link_file.symlink_to(real_file)

            with self.assertRaises(OSError) as error_context:
                adapters.filesystem._open_read_binary(link_file, nofollow=True)
            self.assertEqual(error_context.exception.errno, errno.ELOOP)

            with adapters.filesystem._open_read_binary(link_file) as handle:
                self.assertEqual(handle.read(), b"secret-bytes")

            with mock.patch("os.fdopen", side_effect=OSError("fdopen boom")), self.assertRaises(OSError):
                adapters.filesystem._open_read_binary(real_file, nofollow=True)

    def test_compute_sha256_independent_oracle_and_large_stream_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload_a = b"A" * 65536 + b"X" * 128
            payload_b = b"A" * 65536 + b"Y" * 128
            file_a, file_b, file_c = root / "a.bin", root / "b.bin", root / "c.bin"
            file_a.write_bytes(payload_a)
            file_b.write_bytes(payload_b)
            file_c.write_bytes(payload_a)

            digest_a = adapters.filesystem.compute_sha256(file_a)
            self.assertIsInstance(digest_a, str)
            self.assertEqual(len(digest_a), 16)
            self.assertEqual(digest_a, hashlib.sha256(payload_a).hexdigest()[:16])

            self.assertTrue(adapters.filesystem._files_have_identical_bytes(file_a, file_c))
            self.assertFalse(adapters.filesystem._files_have_identical_bytes(file_a, file_b))
            self.assertFalse(adapters.filesystem._files_have_identical_bytes(file_a, root / "missing.bin"))

            dst = root / "copied.bin"
            self.assertTrue(adapters.filesystem.copy_file_atomic_if_changed(file_a, dst))
            self.assertFalse(adapters.filesystem.copy_file_atomic_if_changed(file_a, dst))
            self.assertTrue(adapters.filesystem.copy_file_atomic_if_changed(file_b, dst))
            self.assertEqual(dst.read_bytes(), payload_b)
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o644)

            sym_a = root / "sym_a.bin"
            sym_a.symlink_to(file_a)
            self.assertFalse(adapters.filesystem._files_have_identical_bytes(sym_a, file_c, nofollow_left=True))
            self.assertTrue(adapters.filesystem._files_have_identical_bytes(sym_a, file_c, nofollow_left=False))

            with (
                mock.patch("os.replace", side_effect=RuntimeError("boom")),
                mock.patch("os.close") as spy_close,
                self.assertRaises(RuntimeError),
            ):
                adapters.filesystem.copy_file_atomic_if_changed(file_a, root / "fail_copy.bin")
            self.assertEqual(list(root.glob(".cdc_tmp_*")), [])
            self.assertFalse(any(call.args == (0,) for call in spy_close.call_args_list))

    def test_write_atomic_same_length_overwrite_and_timestamp_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            nested_target = root / "new_parent" / "out.bin"
            self.assertTrue(adapters.filesystem.write_bytes_atomic(nested_target, b"AAAA"))
            target = nested_target
            self.assertFalse(adapters.filesystem.write_bytes_atomic(target, b"AAAA"))
            self.assertTrue(adapters.filesystem.write_bytes_atomic(target, b"BBBB"))
            self.assertEqual(target.read_bytes(), b"BBBB")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

            link_target = root / "sym.bin"
            link_target.symlink_to(target)
            self.assertTrue(adapters.filesystem.write_bytes_atomic(link_target, b"BBBB"))
            self.assertFalse(link_target.is_symlink())

            md_path = root / "doc.md"
            v1 = "# Doc\n- **최종 갱신**: `2026-12-10 10:00:00`\n- **최종 갱신**: `2026-12-10 10:00:00`\nBody\n"
            v2 = "# Doc\n- **최종 갱신**: `2026-12-12 11:00:00`\n- **최종 갱신**: `2026-12-10 10:00:00`\nBody\n"
            v3 = "# Doc\n- **최종 갱신**: `2026-12-12 11:00:00`\n- **최종 갱신**: `2026-12-12 12:00:00`\nBody\n"
            self.assertTrue(adapters.filesystem.write_text_atomic_if_changed(md_path, v1))
            self.assertFalse(adapters.filesystem.write_text_atomic_if_changed(md_path, v1))
            self.assertFalse(adapters.filesystem.write_text_atomic_if_changed(md_path, v2, ignore_timestamp_line=True))
            self.assertTrue(adapters.filesystem.write_text_atomic_if_changed(md_path, v3, ignore_timestamp_line=True))
            self.assertTrue(adapters.filesystem.write_text_atomic_if_changed(md_path, v2, ignore_timestamp_line=False))
            sym_md = root / "sym_doc.md"
            sym_md.symlink_to(md_path)
            self.assertTrue(adapters.filesystem.write_text_atomic_if_changed(sym_md, v2))
            self.assertFalse(sym_md.is_symlink())
            self.assertTrue(adapters.filesystem.write_text_atomic_if_changed(md_path, "surr \ud800 end"))
            self.assertEqual(md_path.read_text(encoding="utf-8"), "surr \ufffd end")

            temp_unlink_path = root / "cleanup_me.tmp"
            temp_unlink_path.write_bytes(b"x")
            with mock.patch("os.close") as spy_close:
                adapters.filesystem._cleanup_temp_artifact(0, temp_unlink_path)
                adapters.filesystem._cleanup_temp_artifact(-1, None)
            spy_close.assert_called_once_with(0)
            self.assertFalse(temp_unlink_path.exists())

    def test_atomic_hardlink_updates_existing_dst_and_prune_stale_tree_handles_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            src_a, src_b, dst = root / "a.txt", root / "b.txt", root / "dst.txt"
            src_a.write_bytes(b"ONE")
            src_b.write_bytes(b"TWO")
            dst = root / "new_lnk_parent" / "dst.txt"
            adapters.filesystem.atomic_hardlink_or_copy(root / "no_src.txt", dst)
            self.assertFalse(dst.exists())

            adapters.filesystem.atomic_hardlink_or_copy(src_a, dst)
            self.assertTrue(os.path.samefile(src_a, dst))
            adapters.filesystem.atomic_hardlink_or_copy(src_a, dst)
            adapters.filesystem.atomic_hardlink_or_copy(src_b, dst)
            self.assertEqual(dst.read_bytes(), b"TWO")
            self.assertTrue(os.path.samefile(src_b, dst))
            sym_dst = root / "sym_dst.txt"
            sym_dst.symlink_to(src_b)
            adapters.filesystem.atomic_hardlink_or_copy(src_b, sym_dst)
            self.assertFalse(sym_dst.is_symlink())

            tree_root = root / "managed"
            keep_file = tree_root / "sub" / "keep.md"
            stale_file = tree_root / "sub" / "stale.md"
            empty_dir = tree_root / "empty_dir"
            outside_dir = root / "outside_dir"
            outside_keep = outside_dir / "precious.txt"
            keep_file.parent.mkdir(parents=True)
            empty_dir.mkdir()
            outside_dir.mkdir()
            keep_file.write_text("ok", encoding="utf-8")
            stale_file.write_text("del", encoding="utf-8")
            outside_keep.write_text("keep", encoding="utf-8")
            sym_dir = tree_root / "sym_dir"
            sym_dir.symlink_to(outside_dir)

            sym_root = root / "sym_root"
            sym_root.symlink_to(outside_dir)
            adapters.filesystem.prune_stale_tree(sym_root, set())
            self.assertTrue(outside_keep.is_file())

            adapters.filesystem.prune_stale_tree(root / "missing_tree", set())
            adapters.filesystem.prune_stale_tree(tree_root, {keep_file})
            self.assertTrue(keep_file.is_file())
            self.assertFalse(stale_file.exists())
            self.assertFalse(empty_dir.exists())
            self.assertFalse(sym_dir.is_symlink())
            self.assertTrue(outside_keep.is_file())

    def test_wide_bom_bomless_cp949_and_non_text_decoders(self) -> None:
        fs = adapters.filesystem
        self.assertEqual(fs._ASCII_TEXT_BYTES, frozenset({9, 10, 13, *range(32, 127)}))
        self.assertEqual(fs._count_wide_endian_hits("ab".encode("utf-16-le"), 2), (2, 0))
        self.assertEqual(fs._count_wide_endian_hits("ab".encode("utf-16-be"), 2), (0, 2))
        self.assertEqual(fs._count_wide_endian_hits(b"\x01\x41\x01\x42", 2), (0, 0))
        self.assertEqual(fs._select_wide_encoding(2, 0, 2, ("le", "be")), "le")
        self.assertEqual(fs._select_wide_encoding(1, 0, 2, ("le", "be")), "")
        self.assertEqual(fs._select_wide_encoding(2, 2, 2, ("le", "be")), "")
        self.assertEqual(fs._select_wide_encoding(0, 2, 2, ("le", "be")), "be")
        self.assertEqual(fs._select_wide_encoding(0, 1, 2, ("le", "be")), "")

        for encoding in ("utf-16", "utf-32"):
            encoded = "# 제목 key=val\n".encode(encoding)
            decoded = fs._decode_wide_bom_text(encoded)
            self.assertEqual(decoded, "# 제목 key=val\n")
            self.assertFalse(decoded.startswith("\ufeff"))
        self.assertIsNone(fs._decode_wide_bom_text(b"\xff\xfeA"))
        self.assertIsNone(fs._decode_wide_bom_text(b"plain ascii"))

        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            self.assertEqual(fs._decode_bomless_wide_text("ab".encode(encoding), strict_ratio=True), "ab")
        self.assertIsNone(fs._decode_bomless_wide_text("a".encode("utf-16-le"), strict_ratio=False))
        self.assertIsNone(fs._decode_bomless_wide_text(b"\x00a\x00", strict_ratio=False))
        self.assertEqual(fs._decode_bomless_wide_text("가나ab".encode("utf-16-le"), strict_ratio=True), "가나ab")
        self.assertIsNone(fs._decode_bomless_wide_text("가나다a".encode("utf-16-le"), strict_ratio=True))
        self.assertEqual(fs._decode_bomless_wide_text("가나다라ab".encode("utf-16-le"), strict_ratio=False), "가나다라ab")
        self.assertIsNone(fs._decode_bomless_wide_text("가나다라a".encode("utf-16-le"), strict_ratio=False))
        self.assertEqual(fs._decode_utf8_or_bomless("ab".encode("utf-16-le"), ".md"), "ab")
        self.assertEqual(fs._decode_utf8_or_bomless("ab".encode("utf-16-le"), ".bin"), "a\x00b\x00")
        self.assertIsNone(fs._decode_non_utf8_text("한글".encode("cp949"), ".bin"))
        self.assertEqual(fs._decode_non_utf8_text("한글 비밀".encode("cp949"), ".md"), "한글 비밀")

    def test_sanitize_collected_file_json_jsonl_streaming_cp949_and_self_script(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fs = adapters.filesystem
            home = Path("/Users/alice")
            rules = [models.RedactionRule("CORP", "비밀토큰", "<CORP>")]

            self_src, self_dst = root / "self.py", root / "self_out.py"
            self_src.write_text("KEY='AKIAIOSFODNN7EXAMPLE'\n", encoding="utf-8")
            fs.sanitize_collected_file(self_src, self_dst, custom_rules=[], stats={}, is_self_script=True)
            self.assertIn("AKIAIOSFODNN7EXAMPLE", self_dst.read_text(encoding="utf-8"))

            jsonl_src, jsonl_dst = root / "events.jsonl", root / "events_out.jsonl"
            jsonl_src.write_text(
                json.dumps({"/Users/alice/k": "비밀토큰", "~/k": "v2", "note": 'a "quoted" AKIAIOSFODNN7EXAMPLE'}) + "\n"
                + "\nNOT_JSON 비밀토큰 AKIAIOSFODNN7EXAMPLE\n",
                encoding="utf-8",
            )
            jsonl_stats: dict[str, int] = {}
            with mock.patch.object(fs, "_sanitize_jsonl_streaming", wraps=fs._sanitize_jsonl_streaming) as spy_stream:
                fs.sanitize_collected_file(jsonl_src, jsonl_dst, custom_rules=rules, stats=jsonl_stats, home_dir=home)
            self.assertEqual(spy_stream.call_count, 1)
            out_lines = jsonl_dst.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(out_lines), 2)
            self.assertEqual(json.loads(out_lines[0]), {"~/k": "<CORP>", "~/k_1": "v2", "note": 'a "quoted" [REDACTED_API_KEY]'})
            self.assertEqual(out_lines[1], "NOT_JSON <CORP> [REDACTED_API_KEY]")
            self.assertEqual(jsonl_stats.get("CORP"), 2)
            self.assertEqual(stat.S_IMODE(jsonl_dst.stat().st_mode), 0o644)
            self.assertTrue(fs._sanitize_jsonl_streaming(jsonl_src, root / "fresh_out.jsonl", rules, {}, home_dir=home))
            self.assertFalse(fs._sanitize_jsonl_streaming(jsonl_src, jsonl_dst, rules, {}, home_dir=home))

            nul_jsonl = root / "nul.jsonl"
            nul_jsonl.write_bytes(b'{"k":"a\x00b"}\n')
            with self.assertRaises(UnicodeDecodeError) as dec_err:
                fs._sanitize_jsonl_streaming(nul_jsonl, root / "nul_out.jsonl", rules, {}, home_dir=home)
            self.assertEqual((dec_err.exception.start, dec_err.exception.end), (0, 1))

            raw_json = '{"/Users/alice/k": "한글값1 비밀토큰", "~/k": "v2"}'
            json_src, json_dst = root / "data.json", root / "data_out.json"
            txt_src, txt_dst = root / "data.txt", root / "data_out.txt"
            json_src.write_text(raw_json, encoding="utf-8")
            txt_src.write_text(raw_json, encoding="utf-8")
            os.utime(txt_src, (1700000000, 1700000000))
            sym_json = root / "sym_data.json"
            sym_json.symlink_to(json_src)
            json_stats: dict[str, int] = {}
            fs.sanitize_collected_file(sym_json, json_dst, custom_rules=rules, stats=json_stats, home_dir=home)
            fs.sanitize_collected_file(txt_src, txt_dst, custom_rules=rules, stats={}, home_dir=home)
            json_text_out = json_dst.read_text(encoding="utf-8")
            self.assertIn('\n  "~/k":', json_text_out)
            self.assertIn("한글값1 <CORP>", json_text_out)
            self.assertNotIn("비밀토큰", json_text_out)
            self.assertEqual(json_stats.get("CORP"), 1)
            self.assertEqual(json.loads(json_text_out), {"~/k": "한글값1 <CORP>", "~/k_1": "v2"})
            self.assertNotIn("~/k_1", txt_dst.read_text(encoding="utf-8"))
            self.assertEqual(int(txt_dst.stat().st_mtime), 1700000000)

    def test_sanitize_collected_file_cp949_and_binary_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fs = adapters.filesystem
            rules = [models.RedactionRule("CORP", "비밀토큰", "<CORP>")]
            cp949_src, cp949_dst = root / "kor.md", root / "kor_out.md"
            cp949_src.write_bytes("한글과 비밀토큰 확인".encode("cp949"))
            os.utime(cp949_src, (1700000100, 1700000100))
            cp_stats: dict[str, int] = {}
            fs.sanitize_collected_file(cp949_src, cp949_dst, custom_rules=rules, stats=cp_stats)
            self.assertEqual(cp949_dst.read_text(encoding="utf-8"), "한글과 <CORP> 확인")
            self.assertEqual(cp_stats.get("CORP"), 1)
            self.assertEqual(int(cp949_dst.stat().st_mtime), 1700000100)

            bin_src, bin_dst = root / "clean.bin", root / "clean_out.bin"
            bin_src.write_bytes(b"\x80\x81hello\xff")
            bin_stats: dict[str, int] = {}
            fs.sanitize_collected_file(bin_src, bin_dst, custom_rules=[], stats=bin_stats)
            self.assertEqual(bin_stats, {})
            self.assertEqual(bin_dst.read_bytes(), b"\x80\x81hello\xff")

    def test_filesystem_shifted_utf16_bomless_copy_nofollow_and_stats_boundaries(self) -> None:
        filesystem_module = adapters.filesystem
        self.assertIsNone(filesystem_module._try_decode_without_nul(b"a\x00b", "utf-8"))
        self.assertIsNone(filesystem_module._try_decode_without_nul(b"\xff\xfe", "utf-8"))
        self.assertIsNone(filesystem_module._decode_shifted_utf16(b"\x01a\x00b\x00"))
        self.assertIsNone(filesystem_module._decode_shifted_utf16(b"\x01" + "abc".encode("utf-16-le")))
        self.assertEqual(filesystem_module._decode_shifted_utf16(b"X" + "abcd".encode("utf-16-le")), "Xabcd")
        self.assertEqual(filesystem_module._decode_shifted_utf16("abcd".encode("utf-16-le") + b"Y"), "abcdY")
        self.assertEqual(filesystem_module._decode_shifted_utf16(b"X" + "abcd".encode("utf-16-le") + b"Y"), "XabcdY")
        self.assertIsNone(filesystem_module._decode_bomless_wide_text(b"plain-ascii-text", strict_ratio=True))
        self.assertIsNone(filesystem_module._decode_bomless_wide_text(b"a\x00", strict_ratio=False))
        mixed_four_chars = "ab".encode("utf-16-le") + "가나".encode("utf-16-le")
        self.assertEqual(filesystem_module._decode_bomless_wide_text(mixed_four_chars, strict_ratio=True), "ab가나")
        self.assertEqual(filesystem_module._decode_bomless_wide_text("ab".encode("utf-16-le"), strict_ratio=False), "ab")
        self.assertIsNone(filesystem_module._decode_wide_bom_text(b"\xff\xfeA"))
        self.assertEqual(filesystem_module._decode_non_utf8_text("hello".encode("utf-16-le"), ".md"), "hello")
        self.assertEqual(filesystem_module._decode_utf8_or_bomless("hello".encode("utf-16"), ".md"), "hello")

        non_utf8_stats: dict[str, int] = {}
        raw_secret = b"\x80key=AKIAIOSFODNN7EXAMPLE\xff"
        filesystem_module._sanitize_non_utf8_bytes(raw_secret, ".bin", [], non_utf8_stats)
        self.assertEqual(non_utf8_stats.get("NON_UTF8_REDACTED"), 1)
        filesystem_module._sanitize_non_utf8_bytes(raw_secret, ".bin", [], non_utf8_stats)
        self.assertEqual(non_utf8_stats.get("NON_UTF8_REDACTED"), 2)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            real_source = root / "real.txt"
            real_source.write_bytes(b"identical-body")
            real_source.chmod(0o600)
            link_source = root / "link.txt"
            link_source.symlink_to(real_source)
            destination = root / "dest.txt"
            destination.write_bytes(b"identical-body")
            destination.chmod(0o644)
            self.assertFalse(filesystem_module.copy_file_atomic_if_changed(link_source, destination, nofollow_source=False))
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)


class TestPathSecurityAndRedactionGuards(unittest.TestCase):
    """collector/path_security.py 및 collector/redaction.py 경계·보안·감사 카운터 단위 오라클."""

    def test_path_security_self_path_symlink_secrets_and_size_boundaries(self) -> None:
        ps = adapters.path_security
        self.assertTrue(ps.is_collector_self_path(adapters.env_paths.ENTRYPOINT_SCRIPT))
        self.assertTrue(ps.is_collector_self_path(adapters.env_paths.COLLECTOR_PACKAGE_DIR / "redaction.py"))
        self.assertFalse(ps.is_collector_self_path(adapters.env_paths.COLLECTOR_PACKAGE_DIR / "README.md"))
        self.assertTrue(ps.is_collector_self_path(adapters.env_paths.REPO_ROOT / "test_sample.py"))
        self.assertFalse(ps.is_collector_self_path(adapters.env_paths.REPO_ROOT / "other.py"))
        self.assertFalse(ps.is_collector_self_path(Path("/tmp/external/test_advanced_quality.py")))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            allowed_root = root / "allowed"
            sub_dir = allowed_root / "sub"
            sub_dir.mkdir(parents=True)
            in_root_secret = allowed_root / ".env"
            in_root_secret.write_text("SECRET=1", encoding="utf-8")
            in_root_bak = allowed_root / "old.md.bak"
            in_root_bak.write_text("OLD", encoding="utf-8")
            sym_secret = allowed_root / "safe_name.md"
            sym_secret.symlink_to(in_root_secret)
            sym_bak = allowed_root / "safe_bak.md"
            sym_bak.symlink_to(in_root_bak)
            broken_sym = allowed_root / "broken.md"
            broken_sym.symlink_to(allowed_root / "nonexistent.md")
            outside = root / "outside.md"
            outside.write_text("OUT", encoding="utf-8")
            sym_escape = allowed_root / "escape.md"
            sym_escape.symlink_to(outside)
            empty_file = allowed_root / "empty.md"
            empty_file.write_bytes(b"")
            one_byte_file = allowed_root / "one.md"
            one_byte_file.write_bytes(b"x")
            blocked_name_sym = allowed_root / ".env.local"
            blocked_name_sym.symlink_to(one_byte_file)

            self.assertTrue(ps.is_symlink_escaping_root(sym_secret, allowed_root))
            self.assertTrue(ps.is_symlink_escaping_root(sym_bak, allowed_root))
            self.assertTrue(ps.is_symlink_escaping_root(broken_sym, allowed_root))
            self.assertTrue(ps.is_symlink_escaping_root(sym_escape, allowed_root))
            self.assertFalse(ps.is_symlink_escaping_root(one_byte_file, allowed_root))
            self.assertTrue(ps.is_secret_or_blocked_with_symlink(sym_secret))
            self.assertTrue(ps.is_secret_or_blocked_with_symlink(blocked_name_sym))
            self.assertTrue(ps.is_secret_or_blocked_with_symlink(broken_sym))
            self.assertFalse(ps.is_secret_or_blocked_with_symlink(one_byte_file))

            self.assertFalse(ps.is_safe_scoped_file(sub_dir, allowed_root))
            self.assertFalse(ps.is_safe_scoped_file(sym_secret, allowed_root))
            self.assertFalse(ps.is_safe_scoped_file(blocked_name_sym, allowed_root))
            self.assertFalse(ps.is_safe_scoped_file(empty_file, allowed_root, require_non_empty=True))
            self.assertTrue(ps.is_safe_scoped_file(empty_file, allowed_root))
            self.assertTrue(ps.is_safe_scoped_file(one_byte_file, allowed_root, require_non_empty=True))
            nested_file = sub_dir / "nested.md"
            nested_file.write_bytes(b"nested")
            self.assertEqual(ps.sorted_glob(root / "no_dir", "*.md"), [])
            self.assertNotIn(nested_file, ps.sorted_glob(allowed_root, "*.md", recursive=False))
            self.assertIn(one_byte_file, ps.sorted_glob(allowed_root, "*.md", recursive=False))
            self.assertIn(nested_file, ps.sorted_glob(allowed_root, "*.md", recursive=True))
            self.assertIn(one_byte_file, ps.sorted_glob(allowed_root, "*.md", recursive=True))

    def test_redaction_username_length_boundaries_and_blocked_paths(self) -> None:
        red = domain.redaction
        for blocked in (
            Path("/ws/.env"), Path("/ws/.env.prod"), Path("/ws/credentials.json"), Path("/ws/CREDENTIALS.JSON"),
            Path("/ws/k.pem"), Path("/ws/a.bak.2026"), Path("/ws/my-oauth-token.md"), Path("/ws/.DS_Store"),
            Path("/ws/._x"), Path("/ws/scratch/audit_1.md"), Path("/ws/.ssh/id_rsa"), Path("/ws/old.bak/a.md"),
            Path("/ws/subagent_outputs/a.md"), Path("/ws/cbfbdc01-xyz/a.md"),
        ):
            self.assertTrue(red.is_secret_or_blocked_path(blocked), str(blocked))
        for allowed in (Path("/ws/.env.example"), Path("/ws/scratch/notes.md"), Path("/ws/docs/arch.md")):
            self.assertFalse(red.is_secret_or_blocked_path(allowed), str(allowed))

        # 3-value BVA for len(home_user) >= 5 (4 vs 5) + excluded SHORT_COMMON_USERNAMES
        self.assertEqual(red.mask_home_username("zack said hi", home_dir=Path("/Users/zack")), "zack said hi")
        self.assertEqual(red.mask_home_username("/Users/zack/app", home_dir=Path("/Users/zack")), "~/app")
        self.assertEqual(red.mask_home_username("zack1 said hi", home_dir=Path("/Users/zack1")), "coralstay said hi")
        self.assertEqual(red.mask_home_username("admin said hi", home_dir=Path("/Users/admin")), "admin said hi")
        self.assertEqual(red.mask_home_username("by flynn-macpro", home_dir=Path("/Users/flynn_macpro")), "by coralstay")
        self.assertEqual(red.mask_home_username("/Users/alice/a", for_uri=True, home_dir=Path("/Users/alice")), "/Users/coralstay/a")
        self.assertEqual(red.mask_home_username("file:///Users/alice/a", home_dir=Path("/Users/alice")), "file:///Users/coralstay/a")
        self.assertEqual(red.mask_home_username("/Users/alice_admin/a", home_dir=Path("/Users/alice")), "/Users/alice_admin/a")
        self.assertEqual(red.mask_home_username("-Users-alice-proj", home_dir=Path("/Users/alice")), "proj")
        self.assertEqual(red.mask_home_username("-Users-alice", home_dir=Path("/Users/alice")), "coralstay")
        nfd_path = unicodedata.normalize("NFD", "/Users/홍길동유저/a.md")
        self.assertEqual(red.mask_home_username(nfd_path, home_dir=Path("/Users/홍길동유저")), "~/a.md")
        self.assertEqual(red.mask_home_username("/Users/coralstay/a", home_dir=Path("/Users/coralstay")), "/Users/coralstay/a")
        self.assertEqual(red.mask_home_username("/Users/alice/a", home_dir=None), "/Users/alice/a")
        self.assertEqual(red.mask_home_username("", home_dir=Path("/Users/alice")), "")

    def test_redaction_custom_rules_empty_term_stats_surrogates_and_json_collisions(self) -> None:
        red = domain.redaction
        empty_rules = [models.RedactionRule("EMPTY", "", "BOOM")]
        self.assertEqual(red.sanitize_public_text("hello world", custom_rules=empty_rules), "hello world")

        rules = [
            models.RedactionRule("CORP_LONG", "ACME_SECRET_LONG", "<LONG>"),
            models.RedactionRule("CORP_SHORT", "ACME_SECRET", "<SHORT>"),
            models.RedactionRule("DUP_IGNORED", "ACME_SECRET", "<DUP>"),
        ]
        stats: dict[str, int] = {}
        cleaned = red.sanitize_public_text(
            "u=/Users/alice/p k=AKIAIOSFODNN7EXAMPLE a=ACME_SECRET_LONG b=ACME_SECRET c=real@corp.io d=ok@example.com e=u@sub.local f=192.168.1.9 g=8.8.8.8 h=192.168.999.1",
            custom_rules=rules, stats=stats, home_dir=Path("/Users/alice"),
        )
        self.assertIn("u=~/p k=[REDACTED_API_KEY] a=<LONG> b=<SHORT>", cleaned)
        self.assertNotIn("real@corp.io", cleaned)
        self.assertIn("ok@example.com", cleaned)
        self.assertIn("u@sub.local", cleaned)
        self.assertNotIn("192.168.1.9", cleaned)
        self.assertIn("8.8.8.8", cleaned)
        self.assertIn("192.168.999.1", cleaned)
        self.assertEqual(stats, {"LOCAL_HOST_USER": 1, "API_SECRET": 1, "CORP_LONG": 1, "CORP_SHORT": 1, "PRIVATE_IPV4": 1, "PII_EMAIL": 1})

        no_stats_out = red.sanitize_public_text("ACME_SECRET AKIAIOSFODNN7EXAMPLE 192.168.1.9 real@corp.io", custom_rules=rules, stats=None)
        self.assertEqual(no_stats_out, "<SHORT> [REDACTED_API_KEY] [PRIVATE_IP] [REDACTED_EMAIL]")
        self.assertEqual(red.sanitize_public_text("keep \ud800 ACME_SECRET", custom_rules=rules, preserve_surrogates=True), "keep \ud800 <SHORT>")
        self.assertEqual(red.sanitize_public_text("keep \ud800 ACME_SECRET", custom_rules=rules, preserve_surrogates=False), "keep \ufffd <SHORT>")

        jstats: dict[str, int] = {}
        payload: dict[object, object] = {
            "~/k_1": "existing-one",
            "~/k_2": "existing-two",
            "/Users/alice/k": "v0",
            "~/k": ["ACME_SECRET", 7, False, None],
            123: "int-key",
        }
        sanitized_json = red.sanitize_json_value(payload, custom_rules=rules, stats=jstats, home_dir=Path("/Users/alice"))
        self.assertEqual(
            sanitized_json,
            {"~/k_1": "existing-one", "~/k_2": "existing-two", "~/k": "v0", "~/k_3": ["<SHORT>", 7, False, None], 123: "int-key"},
        )
        self.assertEqual(jstats.get("CORP_SHORT"), 1)

    def test_config_constants_secret_dirs_suffixes_patterns_and_cross_platform_redaction(self) -> None:
        config_mod, red = domain.config, domain.redaction
        self.assertEqual(config_mod.MAX_FLAT_FILENAME_BYTES, 240)
        self.assertEqual(config_mod.SHOWCASE_MAX_MD_BYTES, 389120)
        self.assertEqual(config_mod.TRAJECTORY_MAX_TOOL_OUTPUT_CHARS, 1200)
        self.assertEqual(config_mod.TRAJECTORY_MAX_ARG_CHARS, 600)

        for secret_dir_path in (
            Path("/ws/.ssh/config"), Path("/ws/.aws/credentials"),
            Path("/ws/.kube/config"), Path("/ws/.gnupg/secring.gpg"),
        ):
            self.assertTrue(red.is_secret_or_blocked_path(secret_dir_path), str(secret_dir_path))
        for non_secret_dir_path in (Path("/ws/ssh/config"), Path("/ws/aws/notes.md"), Path("/ws/kube/docs.md")):
            self.assertFalse(red.is_secret_or_blocked_path(non_secret_dir_path), str(non_secret_dir_path))

        for suffix in (".pem", ".key", ".p12", ".pfx", ".bak", ".coverage", ".db", ".db-shm", ".db-wal", ".pb", ".pbtxt", ".lock"):
            self.assertTrue(red.is_secret_or_blocked_path(Path(f"/ws/normal_file{suffix}")), suffix)

        pem_block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        public_pem = "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcN\n-----END PUBLIC KEY-----"
        self.assertEqual(red.sanitize_public_text(pem_block), "[REDACTED_PRIVATE_KEY]")
        self.assertEqual(red.sanitize_public_text(public_pem), public_pem)

        self.assertEqual(
            red.sanitize_public_text("GOOGLE_DRIVE_FOLDER_ID='1AbCdEfGhIjKlMnOpQrSt'"),
            "GOOGLE_DRIVE_FOLDER_ID='[REDACTED_DRIVE_ID]'",
        )
        self.assertEqual(red.sanitize_public_text("GOOGLE_DRIVE_FOLDER_ID='short123'"), "GOOGLE_DRIVE_FOLDER_ID='short123'")
        self.assertEqual(
            red.sanitize_public_text("utmctl start 12345678-1234-1234-1234-1234567890ab"),
            "utmctl start [REDACTED_VM_UUID]",
        )
        self.assertEqual(
            red.sanitize_public_text("echo 12345678-1234-1234-1234-1234567890ab"),
            "echo 12345678-1234-1234-1234-1234567890ab",
        )

        api_tokens = (
            "AKIA" + "IOSFODNN7EXAMPLE",
            "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeZx",
            "GOCSPX" + "-abcdef0123456789ABCDEF",
            "sk-proj" + "-abcdefghijklmnopqrstuvwxyz",
            "ghp" + "_1234567890abcdefghijklmnopqrstuvwxyz",
            "github_pat" + "_11ABCDEF0123456789_abcdefghijkl",
            "xoxb" + "-1234567890-abcdefghij",
            "glpat" + "-abcdefghijklmnopqrstuv",
        )
        for token in api_tokens:
            self.assertEqual(red.sanitize_public_text(f"tok={token}"), "tok=[REDACTED_API_KEY]", token)
        self.assertEqual(red.sanitize_public_text("AIzaShort glpat-short"), "AIzaShort glpat-short")

        self.assertEqual(
            red.mask_home_username("/home/zack/secret /Users/zack/key", home_dir=Path("/Users/zack")),
            "/home/coralstay/secret ~/key",
        )
        self.assertEqual(
            red.mask_home_username("/home/flynn_macpro/secret /Users/flynn-macpro/key", home_dir=Path("/Users/flynn_macpro")),
            "/home/coralstay/secret /Users/coralstay/key",
        )
        email_sample = "a@sub.example.com b@team.noreply.github.com c@node.local d@private.corp.io"
        self.assertEqual(
            red.sanitize_public_text(email_sample),
            "a@sub.example.com b@team.noreply.github.com c@node.local [REDACTED_EMAIL]",
        )

    def test_path_security_umask_mode_scoped_write_nofollow_and_prune_guards(self) -> None:
        path_sec = adapters.path_security
        with mock.patch.object(Path, "is_relative_to", side_effect=ValueError("bad")):
            self.assertFalse(path_sec.is_collector_self_path(Path("/other/script.py")))
        with mock.patch.object(os, "umask", side_effect=[0o022, 0o077]) as spy_umask:
            self.assertEqual(path_sec._read_process_umask(), 0o022)
        self.assertEqual(spy_umask.call_args_list, [mock.call(0o077), mock.call(0o022)])
        with mock.patch.object(path_sec, "_read_process_umask", return_value=0o022):
            self.assertEqual(path_sec.resolve_atomic_file_mode(), 0o644)
            self.assertEqual(path_sec.resolve_atomic_file_mode(mode=0o1755), 0o755)
            self.assertEqual(path_sec.resolve_atomic_file_mode(mode=0o777), 0o777)
            self.assertEqual(path_sec.resolve_atomic_file_mode(source_mode=0o400), 0o600)
            self.assertEqual(path_sec.resolve_atomic_file_mode(source_mode=0o444), 0o644)
        with mock.patch.object(path_sec, "_read_process_umask", return_value=0o000):
            self.assertEqual(path_sec.resolve_atomic_file_mode(source_mode=0o755), 0o644)
            self.assertEqual(path_sec.resolve_atomic_file_mode(source_mode=0o400), 0o600)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            base_dir = root / "base"
            base_dir.mkdir()
            with mock.patch.object(Path, "glob", side_effect=OSError("perm")):
                self.assertEqual(path_sec.sorted_glob(base_dir, "*.md"), [])
            with mock.patch.object(Path, "is_file", side_effect=OSError("perm")):
                self.assertFalse(path_sec.is_safe_scoped_file(base_dir / "a.md", base_dir))

            linked_root = root / "linked_root"
            linked_root.symlink_to(base_dir)
            self.assertTrue(path_sec.has_symlink_under_root(root / "outside.md", base_dir))
            self.assertTrue(path_sec.has_symlink_under_root(linked_root / "a.md", linked_root))
            nested_file = base_dir / "nested" / "ok.md"
            nested_file.parent.mkdir()
            nested_file.write_text("ok", encoding="utf-8")
            nested_link = base_dir / "nested_link"
            nested_link.symlink_to(nested_file.parent)
            self.assertTrue(path_sec.has_symlink_under_root(nested_link / "ok.md", base_dir))
            self.assertFalse(path_sec.has_symlink_under_root(nested_file, base_dir))
            self.assertFalse(path_sec.is_safe_non_symlink_scoped_file(nested_link / "ok.md", base_dir))
            self.assertIs(path_sec.is_safe_non_symlink_scoped_file(nested_file, base_dir), True)

            blocking_file = base_dir / "as_file"
            blocking_file.write_text("not-dir", encoding="utf-8")
            with self.assertRaises(PermissionError):
                path_sec.ensure_safe_dir_under_root(blocking_file, base_dir, unlink_symlink=False)
            path_sec.ensure_safe_dir_under_root(blocking_file, base_dir, unlink_symlink=True)
            self.assertTrue(blocking_file.is_dir())
            with mock.patch.object(Path, "is_relative_to", return_value=False), self.assertRaises(PermissionError):
                path_sec.ensure_safe_dir_under_root(base_dir / "escaped", base_dir)

            with path_sec.scoped_write_security(target_root=base_dir, file_mode=None):
                self.assertEqual(path_sec._ACTIVE_WRITE_ROOT.get(), base_dir)
                self.assertIsNone(path_sec._ACTIVE_FILE_MODE_MASK.get())
            self.assertIsNone(path_sec._ACTIVE_WRITE_ROOT.get())
            unscoped_target = root / "unscoped_sub" / "out.txt"
            path_sec.validate_write_destination(unscoped_target)
            self.assertTrue(unscoped_target.parent.is_dir())

    def test_path_security_prune_stale_tree_guards_and_symlink_safety(self) -> None:
        path_sec = adapters.path_security
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            base_dir = root / "base"
            base_dir.mkdir()
            linked_root = root / "linked_root"
            linked_root.symlink_to(base_dir)
            keep_file = base_dir / "keep.md"
            stale_file = base_dir / "stale.md"
            keep_file.write_text("keep", encoding="utf-8")
            stale_file.write_text("stale", encoding="utf-8")
            external_dir = root / "external_dir"
            external_dir.mkdir()
            (external_dir / "precious.txt").write_text("keep", encoding="utf-8")
            child_link = base_dir / "child_link"
            child_link.symlink_to(external_dir)
            path_sec.prune_stale_tree(root / "missing_dir", set())
            path_sec.prune_stale_tree(linked_root, set())
            self.assertTrue(stale_file.is_file())
            path_sec.prune_stale_tree(base_dir, {keep_file})
            self.assertTrue(keep_file.is_file())
            self.assertFalse(stale_file.exists())
            self.assertFalse(child_link.is_symlink())
            self.assertTrue((external_dir / "precious.txt").is_file())

            with mock.patch.object(path_sec, "_read_process_umask", return_value=0o000):
                self.assertEqual(path_sec.resolve_atomic_file_mode(mode=0o777, source_mode=0o777), 0o666)
            with path_sec.scoped_write_security(target_root=None, file_mode=0o600):
                self.assertEqual(path_sec._ACTIVE_FILE_MODE_MASK.get(), 0o600)
                self.assertEqual(path_sec.resolve_atomic_file_mode(), 0o600)
            self.assertIsNone(path_sec._ACTIVE_FILE_MODE_MASK.get())

            readable_file = base_dir / "read_target.txt"
            readable_file.write_text("abcdef", encoding="utf-8")
            readable_file.chmod(0o644)
            self.assertEqual(path_sec.read_text_nofollow(readable_file), "abcdef")
            self.assertEqual(path_sec.read_text_nofollow(readable_file, max_bytes=3), "abc")
            link_to_file = base_dir / "link_read.txt"
            link_to_file.symlink_to(readable_file)
            with self.assertRaises(OSError):
                path_sec.read_text_nofollow(link_to_file)
            with self.assertRaises(PermissionError):
                path_sec.read_text_nofollow(base_dir)
            path_sec.tighten_file_mode_if_wider(readable_file, 0o600)
            self.assertEqual(stat.S_IMODE(readable_file.stat().st_mode), 0o600)
            path_sec.tighten_file_mode_if_wider(readable_file, 0o644)
            self.assertEqual(stat.S_IMODE(readable_file.stat().st_mode), 0o600)

    def test_redaction_percent_parent_patterns_private_key_stats_and_json_kv_stats(self) -> None:
        redaction_module = domain.redaction
        encoded_pattern = redaction_module._build_percent_encoded_user_pattern("a1가")
        self.assertIn("(?:a|%61|%41)", encoded_pattern)
        self.assertIn("(?:1|%31)", encoded_pattern)
        self.assertNotIn("%31|%31", encoded_pattern)
        self.assertIn("%ea%b0%80", encoded_pattern)

        self.assertEqual(redaction_module._build_home_parent_pattern("/private/var/folders"), r"(?:/private)?/var/folders")
        self.assertEqual(redaction_module._build_home_parent_pattern("/private/tmp"), r"(?:/private)?/tmp")
        self.assertEqual(redaction_module._build_home_parent_pattern("/var/folders"), r"(?:/private)?/var/folders")
        self.assertEqual(redaction_module._build_home_parent_pattern("/tmp"), r"(?:/private)?/tmp")
        self.assertEqual(redaction_module._build_home_parent_pattern("/Users"), r"/Users")

        self.assertTrue(redaction_module._contains_user_candidate("%66%6c%79%6e%6e-macpro", "flynn_macpro", "flynn-macpro"))
        self.assertIs(redaction_module._contains_user_candidate("%41%42%43", "flynn_macpro", "flynn-macpro"), False)
        self.assertEqual(redaction_module.mask_home_username("/alice/app", home_dir=Path("/alice")), "~/app")

        no_match_stats: dict[str, int] = {}
        self.assertEqual(redaction_module._replace_private_key_blocks("PRIVATE KEY label only", no_match_stats), "PRIVATE KEY label only")
        self.assertEqual(no_match_stats, {})
        one_key_stats: dict[str, int] = {}
        truncated_no_nl = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA"
        self.assertEqual(redaction_module._replace_private_key_blocks(truncated_no_nl, one_key_stats), "[REDACTED_PRIVATE_KEY]")
        self.assertEqual(one_key_stats, {"PRIVATE_KEY": 1})
        two_key_stats: dict[str, int] = {}
        two_blocks = (
            "-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END PRIVATE KEY-----\n"
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\n# keep tail text"
        )
        self.assertEqual(
            redaction_module._replace_private_key_blocks(two_blocks, two_key_stats),
            "[REDACTED_PRIVATE_KEY]\n[REDACTED_PRIVATE_KEY]# keep tail text",
        )
        self.assertEqual(two_key_stats, {"PRIVATE_KEY": 2})

        ip_pattern = domain.config.re.compile(r"\b\d+\.\d+\.\d+\.\d+\b")
        self.assertEqual(redaction_module._replace_valid_private_ipv4("pub 8.8.8.8", ip_pattern, "[PRIVATE_IP]", {}), "pub 8.8.8.8")
        plain_stats: dict[str, int] = {}
        self.assertEqual(redaction_module.sanitize_public_text("clean text", stats=plain_stats, home_dir=Path("/Users/alice")), "clean text")
        self.assertEqual(plain_stats, {})

        collision_map: dict[object, object] = {}
        redaction_module._insert_collision_safe_key(collision_map, "~/k", "v0")
        redaction_module._insert_collision_safe_key(collision_map, "~/k", "v1")
        redaction_module._insert_collision_safe_key(collision_map, "~/k", "v2")
        self.assertEqual(collision_map, {"~/k": "v0", "~/k_1": "v1", "~/k_2": "v2"})

        json_kv_stats: dict[str, int] = {}
        redaction_module.sanitize_json_value({"api_key": "first-secret"}, custom_rules=[], stats=json_kv_stats)
        self.assertEqual(json_kv_stats.get("GENERIC_KEY_ASSIGN"), 1)
        nested_cleaned = redaction_module.sanitize_json_value(
            {"nested": {"access_token": "second-secret"}}, custom_rules=[], stats=json_kv_stats
        )
        self.assertEqual(nested_cleaned, {"nested": {"access_token": "[REDACTED_KEY]"}})
        self.assertEqual(json_kv_stats.get("GENERIC_KEY_ASSIGN"), 2)
        self.assertEqual(
            redaction_module.sanitize_json_value("AKIAIOSFODNN7EXAMPLE", custom_rules=[], stats={}),
            "[REDACTED_API_KEY]",
        )


class TestCleanupSyncerAndReferencesGuards(unittest.TestCase):
    """collector/cleanup.py, collector/syncer.py, collector/writers/references.py 단위 오라클."""

    def test_cleanup_validate_and_prepare_target_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            home = root / "home"
            workspace_dir = home / "githubs"
            workspace_dir.mkdir(parents=True)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=home)

            cleanup.validate_target_dir(workspace_dir, home / "central-docs", include_global=True, runtime_context=runtime_context)
            cleanup.validate_target_dir(workspace_dir, home / ".claude", include_global=False, runtime_context=runtime_context)
            for bad in (
                workspace_dir, workspace_dir / "sub", home, root, Path("/"),
                home / "github-gardenning", home / "github-gardenning" / "nested",
                home / ".claude", home / ".claude" / "sub", home / ".codex", home / ".cursor", home / ".gemini",
            ):
                with self.assertRaises(ValueError, msg=f"must block {bad}"):
                    cleanup.validate_target_dir(workspace_dir, bad, include_global=True, runtime_context=runtime_context)

            other_workspace = root / "other_workspace"
            other_workspace.mkdir()
            cleanup.validate_target_dir(other_workspace, home / "github-gardenning", include_global=False, runtime_context=runtime_context)

            target = home / "prep_target"
            target.mkdir()
            (target / "by-repo").write_text("file-blocking-dir", encoding="utf-8")
            (target / "prompts").symlink_to(root / "dangling")
            cleanup.prepare_target_directory(target)
            self.assertFalse((target / "by-repo").exists())
            self.assertFalse((target / "prompts").is_symlink())

    def test_cleanup_legacy_purge_manifest_malformed_and_prune_root_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            victim = root / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")

            # 1) Valid MANIFEST.json with traversal attempts
            tg1 = root / "tg1"
            (tg1 / "references").mkdir(parents=True)
            (tg1 / "references" / "README.md").write_text("MANAGED", encoding="utf-8")
            (tg1 / "references" / "custom.md").write_text("USER", encoding="utf-8")
            (tg1 / "decision__old.md").write_text("OLD", encoding="utf-8")
            (tg1 / "keep.txt").write_text("KEEP", encoding="utf-8")
            m1 = tg1 / "MANIFEST.json"
            m1.write_text(json.dumps({"items": [
                {"flat_filename": "../victim.txt"}, {"flat_filename": "decision__old.md"},
                {"flat_filename": "/etc/passwd"}, {"flat_filename": "sub/x.md"}, "not-a-dict",
            ]}), encoding="utf-8")
            self.assertTrue(cleanup._purge_manifest_items(tg1, m1))
            (tg1 / "decision__old.md").write_text("OLD", encoding="utf-8")
            ext_refs = root / "ext_refs"
            ext_refs.mkdir()
            (ext_refs / "README.md").write_text("EXT_KEEP", encoding="utf-8")
            tg_sym = root / "tg_sym"
            tg_sym.mkdir()
            (tg_sym / "references").symlink_to(ext_refs)
            cleanup.purge_legacy_managed_files(tg_sym, tg_sym / "NO.json", clean_all=False)
            self.assertTrue((ext_refs / "README.md").is_file())
            cleanup.clean_previous_managed_files(tg1, m1, clean_all=False, keep_flat_names=None)
            self.assertTrue(victim.exists() and (tg1 / "keep.txt").exists() and (tg1 / "references" / "custom.md").exists())
            self.assertFalse((tg1 / "decision__old.md").exists() or (tg1 / "references" / "README.md").exists())

            # 2) Missing, corrupt, non-dict, non-list MANIFEST fallback to prefix purge
            for label, payload in (("missing", None), ("corrupt", "{bad"), ("list", "[]"), ("bad_items", '{"items": "x"}')):
                tg = root / f"tg_{label}"
                tg.mkdir()
                (tg / "decision__pref.md").write_text("OLD", encoding="utf-8")
                (tg / "user.txt").write_text("KEEP", encoding="utf-8")
                manifest_path = tg / "MANIFEST.json"
                if payload is not None:
                    manifest_path.write_text(payload, encoding="utf-8")
                self.assertFalse(cleanup._purge_manifest_items(tg, manifest_path))
                cleanup.purge_legacy_managed_files(tg, manifest_path, clean_all=False)
                self.assertFalse((tg / "decision__pref.md").exists())
                self.assertTrue((tg / "user.txt").exists())

    def test_cleanup_legacy_purge_clean_all_protects_reserved_names_and_removes_unmanaged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "legacy_clean_all"
            (target / ".git").mkdir(parents=True)
            (target / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (target / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
            (target / ".central-docs.lock").write_text("lock", encoding="utf-8")
            (target / "LICENSE").write_text("AGPL-3.0\n", encoding="utf-8")
            (target / "references").mkdir()
            (target / "references" / "custom.md").write_text("USER_REF", encoding="utf-8")
            (target / "references" / "README.md").write_text("MANAGED_REF", encoding="utf-8")
            (target / "README.md").write_text("MANAGED_ROOT", encoding="utf-8")
            (target / "unmanaged.txt").write_text("DELETE_ME", encoding="utf-8")
            (target / "unmanaged_dir").mkdir()
            (target / "unmanaged_dir" / "nested.txt").write_text("DELETE_DIR", encoding="utf-8")

            cleanup.purge_legacy_managed_files(target, target / "MANIFEST.json", clean_all=True)

            self.assertTrue((target / ".git" / "HEAD").is_file())
            self.assertTrue((target / ".gitignore").is_file())
            self.assertTrue((target / ".central-docs.lock").is_file())
            self.assertTrue((target / "LICENSE").is_file())
            self.assertTrue((target / "references" / "custom.md").is_file())
            self.assertFalse((target / "references" / "README.md").exists())
            self.assertFalse((target / "README.md").exists())
            self.assertFalse((target / "unmanaged.txt").exists())
            self.assertFalse((target / "unmanaged_dir").exists())

    def test_cleanup_prune_stale_root_artifacts_global_temp_and_previous_flat(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            victim = root / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            tg_prune = root / "tg_prune"
            (tg_prune / "prompts").mkdir(parents=True)
            (tg_prune / "trajectories").mkdir(parents=True)
            (tg_prune / ".cdc_tmp_abc.tmp").write_text("TMP", encoding="utf-8")
            (tg_prune / "user_notes.tmp").write_text("KEEP", encoding="utf-8")
            (tg_prune / ".cdc_tmp_noext").write_text("KEEP", encoding="utf-8")
            (tg_prune / "legacy_unprefixed.md").write_text("STALE", encoding="utf-8")
            (tg_prune / "active_doc.md").write_text("ACTIVE", encoding="utf-8")
            cleanup.prune_stale_root_artifacts(
                tg_prune, clean_all=False, keep_flat_names={"active_doc.md"},
                previous_managed_flat_names={"legacy_unprefixed.md", "../victim.txt"}, include_global=True,
            )
            self.assertFalse((tg_prune / ".cdc_tmp_abc.tmp").exists())
            self.assertFalse((tg_prune / "legacy_unprefixed.md").exists())
            self.assertTrue((tg_prune / "user_notes.tmp").exists() and (tg_prune / ".cdc_tmp_noext").exists())
            self.assertTrue((tg_prune / "active_doc.md").exists() and victim.exists())

            (tg_prune / "unmanaged.md").write_text("DEL", encoding="utf-8")
            (tg_prune / "keep_me").write_text("KEEP_TOP", encoding="utf-8")
            cleanup.prune_stale_root_artifacts(
                tg_prune, clean_all=True, keep_flat_names={"active_doc.md"}, keep_top_names={"keep_me"}, include_global=True,
            )
            self.assertTrue((tg_prune / "prompts").is_dir() and (tg_prune / "trajectories").is_dir())
            self.assertTrue((tg_prune / "keep_me").is_file())
            self.assertFalse((tg_prune / "unmanaged.md").exists())

            cleanup.prune_stale_root_artifacts(tg_prune, clean_all=False, keep_flat_names=set(), include_global=False)
            self.assertFalse((tg_prune / "prompts").exists() or (tg_prune / "trajectories").exists())

    def test_syncer_username_masking_empty_skip_and_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "alice_dev"
            workspace_dir = fake_home / "githubs"
            doc_file = workspace_dir / "alice_dev_repo" / "CLAUDE.md"
            doc_file.parent.mkdir(parents=True)
            doc_file.write_text("# Doc for /Users/alice_dev/app\nkey=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            (workspace_dir / "alice_dev_repo" / "empty.md").write_text("", encoding="utf-8")
            (fake_home / ".claude" / "plans").mkdir(parents=True)
            (fake_home / ".claude" / "plans" / "p1.md").write_text("# Global Plan\n", encoding="utf-8")
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            opts = models.CollectOptions(include_global=False, include_tasks=True)

            tg_san = root / "tg_san"
            items_san, _ = syncer.scan_and_sync_flat_items(
                workspace_dir, tg_san, opts, models.RedactionContext(enabled=True), runtime_context, []
            )
            self.assertEqual(len(items_san), 1)
            item_san = items_san[0]
            self.assertNotIn("alice_dev", item_san.flat_filename)
            self.assertNotIn("alice_dev", item_san.source_path)
            self.assertNotIn("alice_dev", item_san.project)
            sanitized_body = (tg_san / item_san.flat_filename).read_text(encoding="utf-8")
            self.assertIn("[REDACTED_API_KEY]", sanitized_body)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sanitized_body)
            self.assertNotIn("alice_dev", sanitized_body)

            items_with_global, _ = syncer.scan_and_sync_flat_items(
                workspace_dir, root / "tg_glob", models.CollectOptions(include_global=True),
                models.RedactionContext(enabled=True), runtime_context, [],
            )
            self.assertEqual(len(items_with_global), 2)

            tg_raw = root / "tg_raw"
            items_raw, _ = syncer.scan_and_sync_flat_items(
                workspace_dir, tg_raw, opts, models.RedactionContext(enabled=False), runtime_context, []
            )
            self.assertEqual(len(items_raw), 1)
            self.assertIn("alice_dev", items_raw[0].flat_filename)
            self.assertIn("alice_dev", items_raw[0].source_path)
            self.assertIn("alice_dev", items_raw[0].project)
            raw_body = (tg_raw / items_raw[0].flat_filename).read_text(encoding="utf-8")
            self.assertIn("AKIAIOSFODNN7EXAMPLE", raw_body)
            self.assertIn("/Users/alice_dev/app", raw_body)

    def test_syncer_collisions_samefile_and_safe_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir = root / "githubs"
            doc_file = workspace_dir / "repo" / "CLAUDE.md"
            doc_file.parent.mkdir(parents=True)
            doc_file.write_text("# Doc\n", encoding="utf-8")
            used = {"decision__proj__doc.md"}
            h0 = hashlib.sha1(b"workspace:proj/doc.md").hexdigest()[:6]
            h1 = hashlib.sha1(b"workspace:proj/doc.md:doc.md:1").hexdigest()[:6]
            h2 = hashlib.sha1(b"workspace:proj/doc.md:doc.md:2").hexdigest()[:6]
            first_alt = syncer.resolve_unique_flat_filename("decision__proj__doc.md", "workspace", "proj/doc.md", "doc.md", used)
            self.assertEqual(first_alt, f"decision__proj__doc__{h0}.md")
            used.add(first_alt.casefold())
            second_alt = syncer.resolve_unique_flat_filename("decision__proj__doc.md", "workspace", "proj/doc.md", "doc.md", used)
            self.assertEqual(second_alt, f"decision__proj__doc__{h1}.md")
            used.add(second_alt.casefold())
            third_alt = syncer.resolve_unique_flat_filename("decision__proj__doc.md", "workspace", "proj/doc.md", "doc.md", used)
            self.assertEqual(third_alt, f"decision__proj__doc__{h2}.md")
            # 3-value BVA around literal MAX_FLAT_FILENAME_BYTES - 24 == 216 (215, 216, 217 bytes)
            under_ext = "." + ("e" * 214)
            exact_ext = "." + ("e" * 215)
            over_ext = "." + ("e" * 216)
            self.assertTrue(syncer.resolve_unique_flat_filename(f"a{under_ext}", "workspace", "r", "f", {f"a{under_ext}"}).endswith(under_ext))
            self.assertTrue(syncer.resolve_unique_flat_filename(f"a{exact_ext}", "workspace", "r", "f", {f"a{exact_ext}"}).endswith(exact_ext))
            self.assertFalse(syncer.resolve_unique_flat_filename(f"a{over_ext}", "workspace", "r", "f", {f"a{over_ext}"}).endswith(over_ext))
            self.assertTrue(syncer.is_same_target_file(doc_file.resolve(), doc_file))
            self.assertFalse(syncer.is_same_target_file(doc_file.resolve(), root / "other.md"))
            sym_same = root / "sym_same.md"
            sym_same.symlink_to(doc_file)
            self.assertFalse(syncer.is_same_target_file(doc_file.resolve(), sym_same))
            outside_f = root / "outside_escape.md"
            outside_f.write_text("escape", encoding="utf-8")
            self.assertIsNone(syncer._resolve_safe_source(outside_f, "workspace", (workspace_dir.resolve(),), set()))
            self.assertIsNone(syncer._resolve_safe_source(doc_file, "workspace", (workspace_dir.resolve(),), {doc_file.resolve()}))
            self.assertIsNone(syncer._resolve_safe_source(doc_file.parent, "workspace", (workspace_dir.resolve(),), set()))

            item_no_layer = models.CollectedItem("design", "project-readme", "p", "workspace", "/s", "p/README.md", "f.md", ".md", 1, "2026", "abc")
            syncer.sort_and_finalize_items([item_no_layer])
            self.assertTrue(bool(item_no_layer.hierarchy_layer))

    def test_syncer_allowed_roots_and_safe_source_scope_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir = fake_home / "githubs"
            garden_dir = fake_home / "github-gardenning"
            doc_file = workspace_dir / "repo" / "CLAUDE.md"
            doc_file.parent.mkdir(parents=True)
            garden_dir.mkdir(parents=True)
            doc_file.write_text("# Doc\nkey=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            workspace_symlink = workspace_dir / "repo" / "linked.md"
            workspace_symlink.symlink_to(doc_file)

            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            allowed_roots = syncer._resolve_allowed_workspace_roots(workspace_dir, runtime_context)
            self.assertEqual(allowed_roots, (workspace_dir.resolve(), garden_dir.resolve()))
            with mock.patch.object(syncer, "resolve_workspace_scan_roots", return_value=[(workspace_dir, None), (workspace_dir, None), (garden_dir, "github-gardenning")]):
                self.assertEqual(syncer._resolve_allowed_workspace_roots(workspace_dir, runtime_context), (workspace_dir.resolve(), garden_dir.resolve()))
            with mock.patch.object(syncer, "resolve_workspace_scan_roots", return_value=[]):
                self.assertEqual(syncer._resolve_allowed_workspace_roots(workspace_dir, runtime_context), (workspace_dir.resolve(),))

            regular_result = syncer._resolve_safe_source(doc_file, "workspace", allowed_roots, set())
            assert regular_result is not None
            self.assertEqual((regular_result[0], regular_result[1], regular_result[2]), (doc_file.resolve(), doc_file, True))

            symlink_result = syncer._resolve_safe_source(workspace_symlink, "workspace", allowed_roots, set())
            assert symlink_result is not None
            self.assertEqual((symlink_result[0], symlink_result[1], symlink_result[2]), (doc_file.resolve(), doc_file.resolve(), True))

            claude_plan = fake_home / ".claude" / "plans" / "ok.md"
            claude_plan.parent.mkdir(parents=True)
            claude_plan.write_text("# Global Plan\n", encoding="utf-8")
            scope_roots = syncer._build_allowed_roots_by_scope(allowed_roots, runtime_context)
            global_result = syncer._resolve_safe_source(
                claude_plan, "global-claude", allowed_roots, set(), allowed_roots_by_scope=scope_roots
            )
            assert global_result is not None
            self.assertEqual((global_result[1], global_result[2]), (claude_plan, True))
            self.assertIsNone(
                syncer._resolve_safe_source(doc_file, "global-claude", allowed_roots, set(), allowed_roots_by_scope=scope_roots)
            )

    def test_syncer_toctou_nofollow_forwarding_and_swap_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            doc_file = fake_home / "githubs" / "repo" / "CLAUDE.md"
            doc_file.parent.mkdir(parents=True)
            doc_file.write_text("# Doc\nkey=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            workspace_symlink = doc_file.parent / "linked.md"
            workspace_symlink.symlink_to(doc_file)

            with mock.patch.object(syncer, "sanitize_collected_file", wraps=syncer.sanitize_collected_file) as spy_san:
                written_san = syncer._write_synced_destination(
                    doc_file.resolve(), doc_file, root / "dest_san.md", True, models.RedactionContext(enabled=True), fake_home
                )
            self.assertIsNotNone(written_san)
            self.assertIs(spy_san.call_args.kwargs["nofollow_source"], True)
            with mock.patch.object(syncer, "copy_file_atomic_if_changed", wraps=syncer.copy_file_atomic_if_changed) as spy_copy:
                written_raw = syncer._write_synced_destination(
                    doc_file.resolve(), doc_file, root / "dest_raw.md", True, models.RedactionContext(enabled=False), fake_home
                )
            self.assertIsNotNone(written_raw)
            self.assertIs(spy_copy.call_args.kwargs["nofollow_source"], True)
            self.assertIsNone(
                syncer._write_synced_destination(
                    doc_file.resolve(), workspace_symlink, root / "swapped_san.md", True, models.RedactionContext(enabled=True), fake_home
                )
            )
            self.assertIsNone(
                syncer._write_synced_destination(
                    doc_file.resolve(), workspace_symlink, root / "swapped_raw.md", True, models.RedactionContext(enabled=False), fake_home
                )
            )

    def test_cleanup_canonicalize_case_folding_inode_and_descendant_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            real_dir = root / "MixedCase"
            real_dir.mkdir()
            sample_file = real_dir / "item.txt"
            sample_file.write_text("payload", encoding="utf-8")
            other_file = root / "other.txt"
            other_file.write_text("other", encoding="utf-8")

            with mock.patch.object(cleanup.sys, "platform", "linux"):
                self.assertEqual(cleanup._canonicalize_on_disk_path(real_dir), real_dir.resolve())
                self.assertIn("MixedCase", cleanup._normalized_boundary_parts(real_dir))
            with mock.patch.object(cleanup.sys, "platform", "darwin"):
                self.assertIn("mixedcase", cleanup._normalized_boundary_parts(real_dir))
                with mock.patch.object(cleanup, "fcntl", object()):
                    self.assertEqual(cleanup._canonicalize_on_disk_path(real_dir), real_dir.resolve())
                nested_missing = real_dir / "sub_a" / "sub_b"
                self.assertEqual(
                    cleanup._canonicalize_on_disk_path(nested_missing),
                    cleanup._canonicalize_on_disk_path(real_dir) / "sub_a" / "sub_b",
                )
                with mock.patch.object(cleanup.fcntl, "fcntl", return_value=b"\x00" * 1024) as spy_fcntl:
                    self.assertEqual(cleanup._canonicalize_on_disk_path(real_dir), real_dir.resolve())
                self.assertEqual(len(spy_fcntl.call_args.args[2]), 1024)
                with mock.patch.object(cleanup.fcntl, "fcntl", return_value=b"/custom/disk\x00junk\x00tail"):
                    self.assertEqual(cleanup._canonicalize_on_disk_path(real_dir), Path("/custom/disk"))

            self.assertIs(cleanup._is_same_existing_inode(sample_file, sample_file), True)
            self.assertIs(cleanup._is_same_existing_inode(sample_file, other_file), False)
            self.assertIs(cleanup._is_same_existing_inode(sample_file, root / "missing.txt"), False)
            with mock.patch.object(cleanup, "_normalized_boundary_parts", side_effect=[("a",), ("b",)]):
                self.assertTrue(cleanup._paths_equivalent(sample_file, sample_file))
            missing_same = root / "nonexistent_dir"
            self.assertTrue(cleanup._paths_equivalent(missing_same, missing_same))
            self.assertTrue(cleanup._is_same_or_descendant(missing_same, missing_same))
            self.assertFalse(cleanup._is_same_or_descendant(other_file, missing_same))
            self.assertFalse(cleanup._is_same_or_descendant(other_file, real_dir))
            with mock.patch.object(cleanup, "_normalized_boundary_parts", side_effect=[("x",), ("y",)]):
                self.assertTrue(cleanup._is_same_or_descendant(sample_file, real_dir))

    def test_syncer_error_paths_and_unsanitized_flat_filename_masking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "alice"
            workspace_dir = fake_home / "githubs"
            target_dir = root / "target"
            doc_path = workspace_dir / "alice-repo" / "CLAUDE.md"
            doc_path.parent.mkdir(parents=True)
            target_dir.mkdir()
            doc_path.write_text("# Doc\nhello\n", encoding="utf-8")

            with mock.patch.object(Path, "resolve", side_effect=OSError("bad")):
                self.assertFalse(syncer.is_same_target_file(doc_path, doc_path))
            self.assertIsNone(syncer._resolve_safe_source(workspace_dir / ".env", "workspace", (workspace_dir.resolve(),), set()))
            self.assertIsNone(
                syncer._resolve_safe_source(doc_path, "unknown-scope", (workspace_dir.resolve(),), set(), allowed_roots_by_scope={})
            )
            secret_file = workspace_dir / "alice-repo" / ".env"
            secret_file.write_text("SECRET=1", encoding="utf-8")
            with mock.patch.object(syncer, "is_secret_or_blocked_with_symlink", return_value=False):
                self.assertIsNone(syncer._resolve_safe_source(secret_file, "workspace", (workspace_dir.resolve(),), set()))
            with mock.patch.object(Path, "stat", side_effect=OSError("stat-fail")):
                self.assertIsNone(syncer._resolve_safe_source(doc_path, "workspace", (workspace_dir.resolve(),), set()))

            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            session = syncer._SyncSession(target_dir=target_dir, allowed_workspace_roots=(workspace_dir.resolve(),))
            candidate = models.ScanCandidate(doc_path, "agent", "root", "alice-repo", "workspace", "alice-repo/CLAUDE.md")
            with mock.patch.object(syncer, "resolve_unique_flat_filename", return_value="../escape.md"):
                self.assertIsNone(syncer._sync_single_candidate(session, candidate, models.RedactionContext(enabled=True), runtime_context))
            with mock.patch.object(syncer, "_write_synced_destination", return_value=None):
                self.assertIsNone(syncer._sync_single_candidate(session, candidate, models.RedactionContext(enabled=True), runtime_context))

            raw_items, _ = syncer.scan_and_sync_flat_items(
                workspace_dir, root / "target_raw", models.CollectOptions(include_global=False, sanitize=False),
                models.RedactionContext(enabled=False), runtime_context, [],
            )
            san_items, _ = syncer.scan_and_sync_flat_items(
                workspace_dir, root / "target_san", models.CollectOptions(include_global=False, sanitize=True),
                models.RedactionContext(enabled=True), runtime_context, [],
            )
            self.assertIn("alice", raw_items[0].flat_filename)
            self.assertNotIn("alice", san_items[0].flat_filename)

    def test_references_writer_all_branches_and_stale_catalog_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "ws", root / "tg"
            workspace_dir.mkdir()
            refs_dir = target / "references"
            (refs_dir / "chip-huyen").mkdir(parents=True)
            (refs_dir / "chip-huyen" / "aie-summary.md").write_text("# AIE\n", encoding="utf-8")
            (refs_dir / "chip-huyen" / ".hidden.md").write_text("skip", encoding="utf-8")
            (refs_dir / "papers" / "notes").mkdir(parents=True)
            (refs_dir / "papers" / "notes" / "01-huyen.md").write_text("# Note 010-1234-5678\n", encoding="utf-8")
            (refs_dir / "papers" / "BIBLIOGRAPHY.bib").write_text("@book{huyen2025}\n", encoding="utf-8")
            (refs_dir / "my-custom.md").write_text("# Custom\n", encoding="utf-8")
            stale_catalog = refs_dir / "verified-library-catalog.md"
            stale_catalog.write_text("# Stale\n", encoding="utf-8")

            self.assertEqual(references._list_safe_files(root / "no_dir"), [])
            out_dir = references.write_references_directory(target, workspace_root=workspace_dir)
            self.assertEqual(out_dir, refs_dir)
            self.assertFalse(stale_catalog.exists())
            self.assertIn("[REDACTED_PHONE]", (refs_dir / "papers" / "notes" / "01-huyen.md").read_text(encoding="utf-8"))
            readme = (refs_dir / "README.md").read_text(encoding="utf-8")
            self.assertIn("my-custom.md", readme)
            self.assertIn("## 4. 서지 인용 메타데이터", readme)
            self.assertIn("01-huyen.md", readme)
            self.assertNotIn("verified-library-catalog.md", readme)
            ch_md = (refs_dir / "chip-huyen-ai-engineering.md").read_text(encoding="utf-8")
            self.assertIn("aie-summary.md", ch_md)
            self.assertNotIn(".hidden.md", ch_md)
            papers_md = (refs_dir / "prompt-hierarchy-papers.md").read_text(encoding="utf-8")
            self.assertIn("| 01 |", papers_md)
            self.assertIn("[읽기 노트]", papers_md)
            self.assertNotIn("| `확인 필요` | [읽기 노트]", papers_md)
            self.assertIn("BIBLIOGRAPHY.bib", papers_md)

            cat_src = workspace_dir / "freeride" / "doctree" / "docs" / "VERIFIED_LIBRARY_CATALOG.md"
            cat_src.parent.mkdir(parents=True)
            cat_src.write_text("# Cat 010-7777-8888\n", encoding="utf-8")
            (refs_dir / "papers" / "BIBLIOGRAPHY.bib").unlink()
            references.write_references_directory(target, workspace_root=workspace_dir, redaction_context=models.RedactionContext(enabled=False))
            self.assertIn("010-7777-8888", (refs_dir / "verified-library-catalog.md").read_text(encoding="utf-8"))
            self.assertIn("verified-library-catalog.md", (refs_dir / "README.md").read_text(encoding="utf-8"))
            self.assertNotIn("## 4. 서지 인용 메타데이터", (refs_dir / "README.md").read_text(encoding="utf-8"))


class TestLockingEnvPathsIoAdaptersRuntime(unittest.TestCase):
    """collector/locking.py, env_paths.py, io_adapters.py, runtime.py 단위 오라클."""

    def test_exclusive_file_lock_permissions_and_contention(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_dir, target_dir = root / "runtime", root / "target"
            runtime_dir.mkdir()
            target_dir.mkdir()
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime_dir)}):
                lock_path = adapters.env_paths.resolve_target_lock_path(target_dir)
                with adapters.locking.ExclusiveFileLock(target_dir, timeout_seconds=1.0):
                    self.assertEqual(stat.S_IMODE(lock_path.parent.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

                holder_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    fcntl.flock(holder_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.assertRaises(TimeoutError, adapters.locking.ExclusiveFileLock(target_dir, timeout_seconds=0.05).__enter__)
                finally:
                    fcntl.flock(holder_fd, fcntl.LOCK_UN)
                    os.close(holder_fd)

    def test_exclusive_file_lock_deadline_boundary_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_dir, target_dir = root / "runtime", root / "target"
            runtime_dir.mkdir()
            target_dir.mkdir()
            with (
                mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime_dir)}),
                mock.patch("fcntl.flock", side_effect=OSError(errno.EAGAIN, "busy")),
                mock.patch("time.monotonic", side_effect=[100.0, 100.0]),
                mock.patch("time.sleep") as spy_sleep,
            ):
                self.assertRaises(TimeoutError, adapters.locking.ExclusiveFileLock(target_dir, timeout_seconds=0.0).__enter__)
            self.assertEqual(spy_sleep.call_count, 0)

            with (
                mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime_dir)}),
                mock.patch("fcntl.flock", side_effect=OSError(errno.EBADF, "bad fd")),
                self.assertRaises(OSError) as error_context,
            ):
                adapters.locking.ExclusiveFileLock(target_dir, timeout_seconds=0.1).__enter__()
            self.assertEqual(error_context.exception.errno, errno.EBADF)

    def test_env_paths_xdg_absolute_guards_and_host_wrappers(self) -> None:
        ep = adapters.env_paths
        self.assertEqual(ep.get_home_dir(), Path.home())
        for sample_target in ("/tmp/central-docs-lock-test", "/Users/coralstay/한글-중앙문서"):
            expected_lock = f"{hashlib.sha256(sample_target.encode('utf-8')).hexdigest()[:24]}.lock"
            actual_lock = domain.paths.compute_target_lock_filename(sample_target)
            self.assertEqual(actual_lock, expected_lock)
            self.assertEqual(len(actual_lock), 29)
        fake_home = Path("/Users/alice_dev")
        self.assertEqual(ep.resolve_xdg_dir("XDG_STATE_HOME", ".local/state", env={}, home_dir=fake_home), fake_home / ".local/state")
        self.assertEqual(ep.resolve_xdg_dir("XDG_STATE_HOME", ".local/state", env={"XDG_STATE_HOME": "relative/dir"}, home_dir=fake_home), fake_home / ".local/state")
        self.assertEqual(ep.resolve_xdg_dir("XDG_STATE_HOME", ".local/state", env={"XDG_STATE_HOME": "/var/state"}, home_dir=fake_home), Path("/var/state"))
        with mock.patch.object(ep, "get_home_dir", return_value=fake_home):
            self.assertEqual(ep.resolve_xdg_dir("XDG_STATE_HOME", ".local/state", env={}), fake_home / ".local/state")

        default_config_path = fake_home / "default.json"
        self.assertEqual(ep.resolve_redaction_config_path(explicit_path=Path("/exp.json"), env={"XDG_CONFIG_HOME": "/x"}), Path("/exp.json"))
        self.assertEqual(ep.resolve_redaction_config_path(default_path=default_config_path, env={"CENTRAL_DOCS_REDACTION_FILE": "/env.json"}), Path("/env.json"))
        self.assertEqual(ep.resolve_redaction_config_path(default_path=default_config_path, env={"XDG_CONFIG_HOME": "rel/cfg"}), default_config_path)
        self.assertEqual(ep.resolve_redaction_config_path(default_path=default_config_path, env={"XDG_CONFIG_HOME": "/abs/cfg"}), Path("/abs/cfg/coralstay/central-docs-redaction.json"))

        target = Path("/tmp/central-docs-lock-test")
        lock_rel = ep.resolve_target_lock_path(target, env={"XDG_RUNTIME_DIR": "relative/run"})
        self.assertTrue(lock_rel.is_absolute())
        self.assertNotIn("relative/run", str(lock_rel))
        lock_abs = ep.resolve_target_lock_path(target, env={"XDG_RUNTIME_DIR": "/run/user/1000"})
        self.assertEqual(lock_abs.parent, Path("/run/user/1000/central-docs-locks"))

        with mock.patch.object(ep, "get_home_dir", return_value=fake_home):
            self.assertEqual(ep.mask_home_username_with_host("/Users/alice_dev/x"), "~/x")
            self.assertEqual(ep.sanitize_public_text_with_host("/Users/alice_dev/x"), "~/x")
            self.assertEqual(ep.sanitize_json_value_with_host({"k": "/Users/alice_dev/x"}, [], {}), {"k": "~/x"})
            self.assertEqual(ep.to_masked_file_uri_with_host("/Users/alice_dev/x"), "file:///Users/coralstay/x")
            self.assertEqual(ep.normalize_project_label_with_host("/Users/alice_dev/p"), "~/p")
            self.assertEqual(ep.normalize_cursor_project_slug_with_host("Users-alice-dev-proj"), "~/proj")
            self.assertEqual(ep.resolve_repo_bucket_with_host("/Users/alice_dev/githubs/app", "", {"app"}), "app")
            self.assertNotIn("alice_dev", ep.build_flat_filename_with_host("design", "workspace", "alice_dev/a.md"))

    def test_io_adapters_rules_jsonl_history_and_sqlite(self) -> None:
        io_mod = adapters.io_adapters
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self.assertEqual(io_mod.load_custom_redaction_rules(root / "missing.json"), [])

            for label, content in (("bad_json", "{"), ("non_dict", "[]"), ("bad_rules", '{"rules": "str"}')):
                config_file = root / f"{label}.json"
                config_file.write_text(content, encoding="utf-8")
                self.assertEqual(io_mod.load_custom_redaction_rules(config_file), [])

            valid_config_file = root / "ok.json"
            valid_config_file.write_text(json.dumps({"rules": [
                "not-a-dict",
                {"terms": "not-a-list"},
                {"category": "", "replacement": "", "terms": [123, "  ", "AB", "ABCD"]},
            ]}), encoding="utf-8")
            loaded = io_mod.load_custom_redaction_rules(valid_config_file)
            self.assertEqual(loaded, [
                models.RedactionRule("CUSTOM_TERM", "ABCD", "[REDACTED]"),
                models.RedactionRule("CUSTOM_TERM", "AB", "[REDACTED]"),
            ])

            self.assertEqual(list(io_mod.iter_nonempty_lines(root / "missing.jsonl")), [])
            jl = root / "mixed.jsonl"
            jl.write_text('\n  \nBAD\n[1,2]\n{"a": 1}\n', encoding="utf-8")
            self.assertEqual(list(io_mod.iter_jsonl_dicts(jl)), [{"a": 1}])

            gem_home = root / ".gemini"
            hist = gem_home / "history.jsonl"
            hist.parent.mkdir()
            hist.write_text(
                '{"conversationId": "", "workspace": "/skip"}\n'
                '{"conversationId": "c1", "workspace": "/ws/a"}\n'
                '{"conversationId": "c2"}\n',
                encoding="utf-8",
            )
            history_index = io_mod.load_antigravity_history_index(hist, gem_home)
            self.assertEqual(history_index.primary_conversations, frozenset({"c1", "c2"}))
            self.assertEqual(history_index.workspace_by_conversation, {"c1": "/ws/a"})
            empty_history_index = io_mod.load_antigravity_history_index(root / "no.jsonl", gem_home)
            self.assertEqual(empty_history_index.primary_conversations, frozenset())

            db_path = root / "ok.sqlite"
            con = sqlite3.connect(str(db_path))
            con.execute("CREATE TABLE t (x INT)")
            con.execute("INSERT INTO t VALUES (42)")
            con.commit()
            con.close()
            self.assertEqual(io_mod.read_sqlite_readonly(root / "no.sqlite", "SELECT 1"), [])
            self.assertEqual(io_mod.read_sqlite_readonly(db_path, "SELECT x FROM t"), [(42,)])
            self.assertEqual(io_mod.read_sqlite_readonly(db_path, "SELECT * FROM no_such_table"), [])

    def test_runtime_context_isolation_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            iso_home = root / "iso_home"
            isolated_workspace = iso_home / "githubs"
            iso_garden = iso_home / "github-gardenning"
            isolated_workspace.mkdir(parents=True)
            iso_garden.mkdir(parents=True)
            default_context = adapters.runtime.RuntimeContext()
            self.assertEqual(default_context.home_dir, Path.home())
            self.assertTrue(default_context.use_env_redaction)
            isolated_context = adapters.runtime.RuntimeContext(home_dir=iso_home)
            self.assertEqual(isolated_context.home_dir, iso_home)
            self.assertFalse(isolated_context.use_env_redaction)
            self.assertEqual(isolated_context.resolve_redaction_path(), isolated_context.redaction_config_path)
            env_context = adapters.runtime.RuntimeContext(home_dir=iso_home, env={"XDG_CONFIG_HOME": "/abs/xdg"})
            self.assertEqual(env_context.home_dir, iso_home)
            self.assertTrue(env_context.use_env_redaction)
            self.assertEqual(env_context.resolve_redaction_path(), Path("/abs/xdg/coralstay/central-docs-redaction.json"))
            explicit_config_path = iso_home / "explicit.json"
            explicit_context = adapters.runtime.RuntimeContext(redaction_config_path=explicit_config_path, env={"XDG_CONFIG_HOME": "/abs/xdg"})
            self.assertFalse(explicit_context.use_env_redaction)
            self.assertEqual(explicit_context.resolve_redaction_path(), explicit_config_path)
            self.assertEqual(len(isolated_context.global_ai_homes()), 4)
            self.assertTrue(bool(isolated_context.current_local_timestamp()) and bool(isolated_context.current_iso_timestamp()))
            scan_roots = adapters.runtime.resolve_workspace_scan_roots(isolated_workspace, isolated_context)
            self.assertEqual(len(scan_roots), 2)
            self.assertEqual(len(adapters.runtime.resolve_workspace_scan_roots(root / "other", isolated_context)), 1)


if __name__ == "__main__":
    unittest.main()
