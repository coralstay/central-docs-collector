# ---
# title: collector/models.py
# description: 수집 자산·프롬프트·실행 궤적·커밋·세션 메타·파이프라인 Parameter/Value Object 모델 정의 (L0 Kernel)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 6-튜플 스캐너 결과, 17개 익명 위치 튜플 파라미터, 18-키/10-키/8-키 비타입 교차 모듈 딕셔너리의
#   Connascence of Position/Meaning을 명시적 이름·타입의 Value Object & Parameter Object로 대체한다.
#   참고 도서: 리팩터링 2판 Ch.3·6-7 (Introduce Parameter Object·Replace Primitive with Object),
#   도메인 주도 개발 시작하기 Ch.1, 엔터프라이즈 애플리케이션 아키텍처 패턴 (Value Object),
#   소프트웨어 아키텍처 The Hard Parts (Connascence 축소), 오브젝트 Ch.2·6.
#   참고 표준: PEP 484 / Python 3.9 dataclasses (slots=True 미사용), ISO/IEC 25010:2023.
# [동작] 기존 JSONL 스키마 호환 3대 핵심 모델(CollectedItem, PromptRecord, TrajectoryEvent)과
#   계층 간 전달용 Value Object(ScanCandidate, RedactionRule, TrajectoryStats, GitCommitRecord,
#   SessionRoleCounts, SessionArchiveMeta, ShowcasePageMeta, PromptToolBuckets, ManifestInput,
#   CollectionArtifacts, AntigravityHistoryIndex 등)를 정의한다.
# [확인] test_central_docs_collector.py의 JSONL 스키마 검증, test_advanced_quality.py 피트니스·회귀 테스트,
#   arch-fitness.py --strict로 검증한다.
# [한계] Python 3.9 호환성을 위해 @dataclass(slots=True)는 사용하지 않으며,
#   sort_ts 필드명은 기존 JSONL 스키마 호환을 위해 유지하고 sort_timestamp_epoch 읽기 속성을 병행 제공한다.
from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path


def _str_field(mapping: Mapping[str, object], key_or_keys: str | tuple[str, ...], default: str = "") -> str:
    """매핑에서 후보 키(단일 또는 튜플)의 첫 비공백 문자열 필드를 추출한다."""
    for key in ((key_or_keys,) if isinstance(key_or_keys, str) else key_or_keys):
        value = mapping.get(key)
        if value is not None and value != "":
            return str(value)
    return default


def _int_field(mapping: Mapping[str, object], key_or_keys: str | tuple[str, ...], default: int = 0) -> int:
    """매핑에서 정수 필드를 유한성·타입 내로잉 후 안전 추출한다 (None/bool/NaN/Inf/비수치 시 기본값)."""
    for key in ((key_or_keys,) if isinstance(key_or_keys, str) else key_or_keys):
        value = mapping.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float, str)) or value == "":
            continue
        if isinstance(value, float) and not math.isfinite(value):
            continue
        try:
            return int(value)
        except (ValueError, OverflowError):
            continue
    return default


@dataclass
class CollectedItem:
    """중앙 저장소에 수집된 개별 파일 1건의 메타데이터 및 원본 매핑 모델."""

    category: str
    subcategory: str
    project: str
    origin_scope: str
    source_path: str
    display_rel_path: str
    flat_filename: str
    extension: str
    size_bytes: int
    modified_at: str
    sha256: str
    hierarchy_layer: str = ""


@dataclass
class PromptRecord:  # ---- 1
    """AI 도구에서 추출한 단일 사용자 프롬프트 모델 (고정 8-키 JSONL 스키마 호환)."""

    timestamp_iso: str
    sort_ts: float
    tool: str
    channel: str
    project: str
    session_id: str
    source_path: str
    prompt_text: str

    @property
    def sort_timestamp_epoch(self) -> float:
        """명확한 단위(Unix epoch seconds) 접근자 별칭."""
        return self.sort_ts


@dataclass
class TrajectoryEvent:
    """L4 세션 실행 궤적 단일 스텝 모델."""

    session_id: str
    step_index: int
    timestamp_iso: str
    sort_ts: float
    tool: str
    project: str
    role: str
    tool_name: str
    content: str
    source_path: str

    @property
    def sort_timestamp_epoch(self) -> float:
        """명확한 단위(Unix epoch seconds) 접근자 별칭."""
        return self.sort_ts


@dataclass(frozen=True)
class ScanCandidate:  # ---- 2
    """스캐너가 발견한 단일 수집 후보 파일 Value Object (L5 경계에서만 6-튜플 변환)."""

    source_path: Path
    category: str
    subcategory: str
    project: str
    origin_scope: str
    display_rel_path: str

    def to_legacy_tuple(self) -> tuple[Path, str, str, str, str, str]:
        """기존 scan_workspace/scan_global_ai_dirs 6-튜플 계약을 L5 경계에서 보존한다."""
        return (self.source_path, self.category, self.subcategory, self.project, self.origin_scope, self.display_rel_path)

    @classmethod
    def coerce(cls, raw_candidate: ScanCandidate | tuple[Path, str, str, str, str, str]) -> ScanCandidate:
        """ScanCandidate 또는 레거시 6-튜플을 ScanCandidate로 정규화한다."""
        return raw_candidate if isinstance(raw_candidate, cls) else cls(*raw_candidate)


@dataclass(frozen=True)
class RedactionRule:
    """사용자 정의 공개 정화 규칙 Value Object (기존 3-튜플 CoP 대체)."""

    category: str
    term: str
    replacement: str

    def to_legacy_tuple(self) -> tuple[str, str, str]:
        """L5 파사드 호환용 (category, term, replacement) 3-튜플을 반환한다."""
        return (self.category, self.term, self.replacement)

    @classmethod
    def coerce(cls, raw_rule: RedactionRule | tuple[str, str, str]) -> RedactionRule:
        """RedactionRule 또는 레거시 3-튜플을 RedactionRule로 정규화한다."""
        return raw_rule if isinstance(raw_rule, cls) else cls(raw_rule[0], raw_rule[1], raw_rule[2])


@dataclass(frozen=True)
class TrajectoryStats:
    """L4 세션 궤적 집계 Value Object (익명 tuple[int, int] CoP 대체)."""

    session_count: int = 0
    event_count: int = 0

    def as_tuple(self) -> tuple[int, int]:
        """레거시 (session_count, event_count) 2-튜플을 반환한다."""
        return (self.session_count, self.event_count)

    @classmethod
    def coerce(cls, raw_stats: TrajectoryStats | tuple[int, int] | None) -> TrajectoryStats:
        """TrajectoryStats, 2-튜플, 또는 None을 안전한 TrajectoryStats로 정규화한다."""
        if raw_stats is None:
            return cls(0, 0)
        if isinstance(raw_stats, cls):
            return raw_stats
        return cls(_int_field({"v": raw_stats[0]}, "v"), _int_field({"v": raw_stats[1]}, "v"))


@dataclass
class GitCommitRecord:
    """추출된 단일 Git 커밋 메타데이터 모델 (비타입 8-키 딕셔너리 대체)."""

    hash: str
    date: str
    author: str
    signature_status: str
    signer: str
    subject: str
    trailers: str
    repo_path: str

    def to_dict(self) -> dict[str, str]:
        """L5 레거시 파사드 호환용 8-키 딕셔너리를 반환한다."""
        return {
            "hash": self.hash, "date": self.date, "author": self.author, "sig_status": self.signature_status,
            "signer": self.signer, "subject": self.subject, "trailers": self.trailers, "repo_path": self.repo_path,
        }

    @classmethod
    def coerce(cls, raw_commit: GitCommitRecord | Mapping[str, object]) -> GitCommitRecord:
        """GitCommitRecord 또는 레거시 8-키 딕셔너리를 GitCommitRecord로 정규화한다."""
        if isinstance(raw_commit, cls):
            return raw_commit
        return cls(
            _str_field(raw_commit, "hash"), _str_field(raw_commit, "date"), _str_field(raw_commit, "author"),
            _str_field(raw_commit, ("signature_status", "sig_status")), _str_field(raw_commit, "signer"),
            _str_field(raw_commit, "subject"), _str_field(raw_commit, "trailers"), _str_field(raw_commit, "repo_path"),
        )


@dataclass(frozen=True)
class SessionRoleCounts:
    """단일 세션 궤적의 역할별 이벤트 건수 Value Object."""
    user: int
    assistant: int
    tool_call: int
    tool_result: int


@dataclass(frozen=True)
class SessionArchiveMeta:
    """기록된 단일 세션 궤적 아카이브 메타데이터 Value Object (비타입 18-키 딕셔너리 대체)."""
    session_id: str
    short_id: str
    tool: str
    tool_slug: str
    project: str
    bucket: str
    first_timestamp: str
    last_timestamp: str
    role_counts: SessionRoleCounts
    total_events: int
    parts: int
    first_markdown_rel_path: str
    jsonl_rel_path: str
    jsonl_size: int
    markdown_size: int

    def to_dict(self) -> dict[str, object]:
        """L5 레거시 파사드 호환용 18-키 딕셔너리를 반환한다."""
        counts = self.role_counts
        return {
            "session_id": self.session_id, "short_id": self.short_id, "tool": self.tool, "tool_slug": self.tool_slug,
            "project": self.project, "bucket": self.bucket, "first_ts": self.first_timestamp,
            "last_ts": self.last_timestamp, "user_cnt": counts.user, "assistant_cnt": counts.assistant,
            "tool_call_cnt": counts.tool_call, "tool_result_cnt": counts.tool_result,
            "total_events": self.total_events, "parts": self.parts, "first_md_rel": self.first_markdown_rel_path,
            "jsonl_rel": self.jsonl_rel_path, "jsonl_size": self.jsonl_size, "md_size": self.markdown_size,
        }

    @classmethod
    def coerce(cls, raw_meta: SessionArchiveMeta | Mapping[str, object]) -> SessionArchiveMeta:
        """SessionArchiveMeta 또는 레거시 18-키 딕셔너리를 정규화한다."""
        if isinstance(raw_meta, cls):
            return raw_meta
        counts = SessionRoleCounts(
            _int_field(raw_meta, "user_cnt"), _int_field(raw_meta, "assistant_cnt"),
            _int_field(raw_meta, "tool_call_cnt"), _int_field(raw_meta, "tool_result_cnt"),
        )
        return cls(
            _str_field(raw_meta, "session_id"), _str_field(raw_meta, "short_id"), _str_field(raw_meta, "tool"),
            _str_field(raw_meta, "tool_slug"), _str_field(raw_meta, "project"),
            _str_field(raw_meta, "bucket", "_global"),
            _str_field(raw_meta, ("first_timestamp", "first_ts")), _str_field(raw_meta, ("last_timestamp", "last_ts")),
            counts, _int_field(raw_meta, "total_events"), _int_field(raw_meta, "parts", 1),
            _str_field(raw_meta, ("first_markdown_rel_path", "first_md_rel")),
            _str_field(raw_meta, ("jsonl_rel_path", "jsonl_rel")),
            _int_field(raw_meta, "jsonl_size"), _int_field(raw_meta, ("markdown_size", "md_size")),
        )


@dataclass(frozen=True)
class ShowcasePageMeta:
    """프롬프트 쇼케이스 월·파트 분할 페이지 메타데이터 Value Object (비타입 10-키 딕셔너리 대체)."""
    tool: str
    tool_slug: str
    year_month: str
    part: int
    total_parts: int
    rel_path: str
    count: int
    first_timestamp: str
    last_timestamp: str
    size_bytes: int

    def to_dict(self) -> dict[str, object]:
        """L5 레거시 파사드 호환용 10-키 딕셔너리를 반환한다."""
        return {
            "tool": self.tool, "tool_slug": self.tool_slug, "ym": self.year_month,
            "part": self.part, "total_parts": self.total_parts, "rel_path": self.rel_path,
            "count": self.count, "first_ts": self.first_timestamp, "last_ts": self.last_timestamp,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class PromptToolBuckets:
    """도구별 프롬프트 분류 버킷 (prompts.py와 prompts_showcase.py 중복 필터링 SSOT)."""
    claude: list[PromptRecord]
    antigravity: list[PromptRecord]
    codex: list[PromptRecord]
    cursor: list[PromptRecord]
    claude_and_antigravity: list[PromptRecord]
    other: list[PromptRecord]
    all_records: list[PromptRecord]

    @classmethod
    def from_records(cls, records: Sequence[PromptRecord]) -> PromptToolBuckets:
        """전체 프롬프트 시퀀스를 단일 패스로 4대 도구 및 쇼케이스 그룹으로 분할한다."""
        claude, antigravity, codex, cursor, claude_and_antigravity, other = [], [], [], [], [], []
        for record in records:
            if record.tool == "Claude Code":
                claude.append(record)
                claude_and_antigravity.append(record)
            elif record.tool.startswith("Antigravity"):
                antigravity.append(record)
                claude_and_antigravity.append(record)
            else:
                other.append(record)
                if record.tool == "Codex":
                    codex.append(record)
                elif record.tool == "Cursor":
                    cursor.append(record)
        return cls(claude, antigravity, codex, cursor, claude_and_antigravity, other, list(records))


@dataclass(frozen=True)
class AntigravityHistoryIndex:
    """Antigravity history.jsonl에서 추출한 워크스페이스 매핑 및 주 세션 ID 집합 SSOT."""
    workspace_by_conversation: dict[str, str]
    primary_conversations: frozenset[str]


@dataclass
class RedactionContext:
    """공개 정화 활성 여부, 사용자 정의 규칙, 정화 통계 집계를 하나로 묶는 Parameter Object (EC-10)."""
    enabled: bool = True
    custom_rules: list[RedactionRule | tuple[str, str, str]] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class CollectOptions:
    """collect_all 파이프라인 실행 옵션 Parameter Object."""

    include_global: bool = True
    include_tasks: bool = True
    clean_all: bool = False
    git_snapshot: bool = False
    git_push: bool = False
    notify: bool = False
    sanitize: bool = True

    @classmethod
    def from_kwargs(cls, kwargs: Mapping[str, object]) -> CollectOptions:
        """알 수 없는 키워드 인자를 거부하며 CollectOptions를 생성한다."""
        allowed = {"include_global", "include_tasks", "clean_all", "git_snapshot", "git_push", "notify", "sanitize"}
        unknown_keys = sorted(set(kwargs.keys()) - allowed)
        if unknown_keys:
            raise TypeError(f"collect_all() got unexpected keyword argument(s): {', '.join(unknown_keys)}")
        return cls(
            bool(kwargs.get("include_global", True)), bool(kwargs.get("include_tasks", True)),
            bool(kwargs.get("clean_all", False)), bool(kwargs.get("git_snapshot", False)),
            bool(kwargs.get("git_push", False)), bool(kwargs.get("notify", False)),
            bool(kwargs.get("sanitize", True)),
        )


@dataclass
class PreviousTargetState:
    """재수집 전 기존 타겟 디렉터리에서 읽은 이전 스냅샷·Append-only 승계 상태."""
    manifest: dict[str, object] | None = None
    stats: dict[str, int] = field(default_factory=dict)
    managed_flat_names: set[str] = field(default_factory=set)
    existing_prompts: list[PromptRecord] = field(default_factory=list)
    existing_trajectories: dict[str, list[TrajectoryEvent]] = field(default_factory=dict)


@dataclass(frozen=True)
class ManifestInput:
    """MANIFEST.json 코어 조립에 필요한 명명 Parameter Object (aux_meta 튜플 대체)."""
    workspace_root: Path
    target_dir: Path
    collected_items: list[CollectedItem]
    prompt_records: list[PromptRecord]
    preserved_prompt_count: int
    commits_by_repo: Mapping[str, Sequence[GitCommitRecord | Mapping[str, object]]]
    trajectory_stats: TrajectoryStats


@dataclass(frozen=True)
class CollectionArtifacts:
    """파이프라인 중간 산출물 묶음 Parameter Object (aux_bundle 튜플 대체)."""
    collected_items: list[CollectedItem]
    seen_sources: set[Path]
    prompt_records: list[PromptRecord]
    preserved_prompt_count: int
    commits_by_repo: dict[str, list[GitCommitRecord]]
    repo_trajectories: dict[str, list[SessionArchiveMeta]]
    trajectory_stats: TrajectoryStats
    previous_state: PreviousTargetState


@dataclass
class AuditSnapshot:
    """COVERAGE_AUDIT 평가에 필요한 입력 데이터 묶음 Parameter Object."""
    target_dir: Path
    workspace_root: Path
    items: list[CollectedItem]
    prompt_count: int
    preserved_prompt_count: int
    commits_by_repo: Mapping[str, Sequence[GitCommitRecord | Mapping[str, object]]]
    previous_stats: dict[str, int]
    include_global: bool = True
    redaction_stats: dict[str, int] | None = None
    trajectory_stats: TrajectoryStats | tuple[int, int] | None = field(default_factory=TrajectoryStats)
    collected_sources: set[Path] | None = None
    preserve_if_unchanged: bool = False
    extra_warnings: list[str] = field(default_factory=list)
    redaction_context: RedactionContext | None = None

    def __post_init__(self) -> None:
        """trajectory_stats 입력(튜플·None 포함)을 TrajectoryStats로 정규화한다."""
        self.trajectory_stats = TrajectoryStats.coerce(self.trajectory_stats)

    @property
    def normalized_trajectory_stats(self) -> TrajectoryStats:
        """항상 정규화된 TrajectoryStats 인스턴스를 반환한다."""
        return TrajectoryStats.coerce(self.trajectory_stats)


@dataclass(frozen=True)
class AuditEvaluation:
    """커버리지·단조성 감사 순수 판정 결과 (Split Phase 출력)."""
    warnings: list[str]
    unclassified_docs: list[str]
    excluded_noise_docs: int
    excluded_secret_files: int
    current_decisions: int
    current_commits: int
    claude_ttl_status: str


# ======== 노트 ========
# 1 단계적 식별자 개명 및 JSONL 스키마 호환
#   설명: prompts/README.md와 test_central_docs_collector.py가 asdict() 키로 sort_ts를 기대하므로
#     필드명은 유지하되 sort_timestamp_epoch 읽기 속성을 제공해 단위를 명시한다.
#   관련: Code Complete 2 Ch.11 (변수의 힘), 리팩터링 2판 Ch.6
#   개념: 스키마 하위 호환, 단위 명시
# 2 Connascence of Position & Meaning 제거
#   설명: 익명 튜플 파라미터와 비타입 딕셔너리를 명시적 Value Object로 치환하고 L5 경계에서만 변환한다.
#   관련: 소프트웨어 아키텍처 The Hard Parts, 엔터프라이즈 애플리케이션 아키텍처 패턴
#   개념: Value Object, Connascence 축소
