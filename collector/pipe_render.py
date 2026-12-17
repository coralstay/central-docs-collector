# ---
# title: collector/pipe_render.py
# description: AE-01·AE-09 표준 5키 JSON 및 NDJSON 파이프 출력 렌더러 (L4 CLI)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] collector/cli.py와 collector/ops.py가 각각 450줄 모듈 길이 상한을 넘지 않도록
#   AE-01·AE-09 파이프 전용 JSON/NDJSON 봉투 직렬화 책임을 단일 모듈로 분리한다.
#   참고 표준: RFC 8259 (JSON), NDJSON, engineering-baselines 02-agent-ergonomic-cli-spec.md.
# [동작] 입력: 명령명·판정·요약·항목 목록·출력 형식(json|ndjson) → 처리: 표준 5키 봉투 조립 →
#   출력: stdout에 유효한 UTF-8 JSON 또는 줄바꿈 구분 JSON(NDJSON) 1회 방출.
# [확인] test_unit_domain_and_cli.py, test_unit_writers_ops_and_facade.py, cli-audit --pipe-probe로 검증한다.
# [한계] text 형식 사람용 요약 출력은 각 호출 측(cli.py·ops.py)에 남겨 두고 파이프 직렬화만 담당한다.
from __future__ import annotations

import json
from pathlib import Path

PIPE_FORMATS: frozenset[str] = frozenset({"json", "ndjson"})


def is_pipe_format(output_format: str) -> bool:
    """출력 형식이 기계 판독 파이프 형식(json 또는 ndjson)인지 판별한다."""
    return output_format in PIPE_FORMATS


def emit_pipe_envelope(
    command: str,
    verdict: str,
    summary: dict[str, object],
    items: list[dict[str, object]],
    output_format: str,
) -> None:
    """AE-01·AE-09 표준 5키 JSON 또는 NDJSON 레코드를 stdout으로 출력한다."""
    if output_format == "ndjson":
        for item in items:
            record = {
                "schema_version": 1,
                "tool": "central-docs",
                "command": command,
                "verdict": verdict,
                **item,
            }
            print(json.dumps(record, ensure_ascii=False), flush=True)
        return
    payload = {
        "schema_version": 1,
        "tool": "central-docs",
        "command": command,
        "verdict": verdict,
        "summary": summary,
        "items": items,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def format_collection_pipe_output(
    items: list[object],
    prompt_count: int,
    target_dir: Path,
    index_path: Path,
    manifest_path: Path,
    output_format: str,
) -> None:
    """수집 결과를 AE-01 표준 5키 JSON 또는 NDJSON 파이프 봉투로 출력한다."""
    serialized_items: list[dict[str, object]] = [
        {
            "path": str(getattr(item, "source_path", "")),
            "category": str(getattr(item, "category", "")),
            "subcategory": str(getattr(item, "subcategory", "")),
            "project": str(getattr(item, "project", "")),
            "flat_filename": str(getattr(item, "flat_filename", "")),
            "extension": str(getattr(item, "extension", "")),
        }
        for item in items
    ]
    emit_pipe_envelope(
        command="collect",
        verdict="PASS",
        summary={
            "files": len(serialized_items),
            "prompts": prompt_count,
            "target_dir": str(target_dir),
            "index_path": str(index_path),
            "manifest_path": str(manifest_path),
        },
        items=serialized_items,
        output_format=output_format,
    )


def emit_launchd_pipe_status(
    *,
    label: str,
    plist_path: Path | None,
    installed: bool,
    output_format: str,
    platform: str | None = None,
) -> None:
    """launchd 점검 결과를 JSON/NDJSON 파이프 봉투로 출력한다."""
    if platform is not None:
        emit_pipe_envelope("launchd-status", "FAIL", {"platform": platform, "installed": False}, [], output_format)
        return
    item: dict[str, object] = {"path": str(plist_path), "label": label, "installed": installed}
    emit_pipe_envelope(
        "launchd-status",
        "PASS" if installed else "FAIL",
        {"label": label, "installed": installed},
        [item],
        output_format,
    )


def emit_find_pipe_error(keyword_raw: str, error_message: str, output_format: str) -> None:
    """키워드 검색 실패 상태를 JSON/NDJSON 파이프 봉투로 출력한다."""
    if output_format == "ndjson":
        record = {
            "schema_version": 1,
            "tool": "central-docs",
            "command": "find",
            "verdict": "FAIL",
            "query": keyword_raw,
            "matches": 0,
            "error": error_message,
        }
        print(json.dumps(record, ensure_ascii=False), flush=True)
        return
    emit_pipe_envelope("find", "FAIL", {"query": keyword_raw, "matches": 0, "error": error_message}, [], output_format)


def emit_find_pipe_result(keyword_raw: str, matches: list[dict[str, object]], output_format: str) -> None:
    """키워드 검색 매칭 목록을 JSON/NDJSON 파이프 봉투로 출력한다."""
    pipe_items = [
        {
            "kind": "file",
            "path": str(item.get("source_path", "")),
            "category": str(item.get("category", "")),
            "subcategory": str(item.get("subcategory", "")),
            "project": str(item.get("project", "")),
            "flat_filename": str(item.get("flat_filename", "")),
        }
        for item in matches
    ]
    emit_pipe_envelope("find", "PASS", {"query": keyword_raw, "matches": len(pipe_items)}, pipe_items, output_format)
