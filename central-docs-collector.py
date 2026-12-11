#!/usr/bin/env python3
# ---
# title: central-docs-collector.py
# description: 워크스페이스·글로벌 AI 설정의 설계·운영·보안 문서와 프롬프트 기록을 중앙 폴더에 평탄하게 수집하고 인덱스를 만든다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-11'
# ---
# [왜] 여러 저장소에 흩어진 설계·의사결정·운영·보안 문서와 4대 AI 도구(Claude, Antigravity, Codex, Cursor)의
#   전역 규칙·프롬프트·세션 궤적을 단일 중앙 아카이브(~/central-docs)에 통합 보존하기 위해 만든다.
# [동작] 워크스페이스와 글로벌 AI 경로를 결정적 순서로 스캔해 시크릿·*.bak·외부 노이즈를 제외한 자산을 수집한다.
#   수집 사본에는 공개용 다계층 정화 필터를 적용하고, 평탄 파일과 L0~L4 트리·인덱스·매니페스트를 원자적으로 동기화한다(동일 시 재기록 생략).
# [확인] python3 -m unittest, pytest(Hypothesis 활성), source-header lint --strict, ruff check 및
#   격리 워크스페이스 대상 CLI 2회 연속 실행의 바이트 동일성(멱등성)으로 검증한다.
# [한계] macOS launchd 관리 옵션(--install-launchd/--uninstall-launchd/--launchd-status)과 알림(--notify)은 darwin 전용이다.
#   스캔 중 외부 프로세스가 원본 파일을 실시간 수정하는 분산 트랜잭션 격리는 제공하지 않는다.
#
# ==============================================================================
# [1. 사용법 가이드 (CLI USAGE & CUSTOMIZATION GUIDE)]
# ==============================================================================
#
# ■ 기본 실행 (사전 단위 테스트 자동 수행 후 전체 수집 실행)
#   $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py
#   또는
#   $ python3 ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py
#
# ■ 주요 CLI 옵션별 실행 예시
#   1) 키워드 검색 (수집된 파일명·원본 경로 + 과거 프롬프트 본문 동시 검색)
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py -f "PostgreSQL"
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --find "eBPF"
#
#   2) 단위·통합 테스트만 단독 실행 (파일 수집 없이 검증 테스트만 수행)
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --test
#
#   3) 사전 테스트 생략하고 즉시 수집 (빠른 실행)
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --skip-test
#
#   4) 글로벌 AI 경로(~/.claude, ~/.gemini) 제외하고 ~/githubs 워크스페이스만 수집
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --no-global
#
#   5) backlog/tasks/*.md 태스크 카드 제외하고 수집 (기본값은 tasks 포함 전수 수집)
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --no-tasks
#
#   6) 중앙 폴더(~/central-docs)의 기존 파일을 모두 비우고 처음부터 클린 수집
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --clean-all
#
#   7) 스캔할 워크스페이스(-w) 또는 저장할 타겟 폴더(-t) 직접 지정
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py -w ~/githubs -t ~/central-docs
#
#   8) launchd 자동 실행용: 로컬 Git 스냅샷 자동 커밋(--git-snapshot) + 경고 시 macOS 알림(--notify) + 선택적 원격 push(--git-push)
#      $ ~/githubs/dev-tools/central-docs-collector/central-docs-collector.py --git-snapshot --notify
#
#   9) macOS launchd 백그라운드 에이전트 설치 / 상태 확인 / 해제 (기본 3시간 = 10800초)
#      $ central-docs --install-launchd
#      $ central-docs --install-launchd --launchd-interval 3600 --git-push
#      $ central-docs --launchd-status
#      $ central-docs --uninstall-launchd
#
# ■ 수동 커스터마이징 방법 (파일 추가/제외하고 싶을 때)
#   - 아래 [섹션 1] 사용자 설정(USER CONFIGURATION)의 상수 집합(set)에
#     파일명이나 폴더명을 추가/삭제한 뒤 실행하면 즉시 반영 및 테스트 검증됩니다.
#     • 수집할 프롬프트 문서 추가 : PROMPT_EXACT_NAMES
#     • 수집할 에이전트 문서 추가 : AGENT_EXACT_NAMES
#     • 수집할 설계/구현 문서 추가: DESIGN_DOC_NAMES, DESIGN_CONFIG_NAMES
#     • 수집할 운영/보안 설정 추가: OPS_SEC_EXACT_NAMES, SECURITY_POLICY_NAMES
#     • 스캔 제외할 디렉터리 추가 : EXCLUDED_DIR_NAMES, EXTERNAL_NOISE_DIRS
#     • 절대 수집 금지할 시크릿   : SECRET_FILE_NAMES, SECRET_SUFFIXES
#
# ==============================================================================
# [2. 프로그램 실행 흐름도 (PROGRAM EXECUTION FLOWCHART)]
# ==============================================================================
#
#   [터미널 실행: central-docs-collector.py]
#                      │
#                      ▼
#        ┌───────────────────────────┐
#        │  build_arg_parser()       │ ── CLI 인자 파싱 (-w, -t, -f, --test 등)
#        └─────────────┬─────────────┘
#                      │
#         ┌────────────┴────────────┐
#         ▼ (--test 옵션)           ▼ (-f / --find 옵션)
#   ┌───────────────────┐     ┌─────────────────────────┐
#   │ run_self_tests(v) │     │ run_keyword_search()    │
#   │ • unittest 실행   │     │ • _nfc() 정규화 검색    │
#   │ • 결과 출력 후 종료│     │ • MANIFEST + PROMPTS    │
#   └───────────────────┘     └─────────────────────────┘
#                      │ (기본 수집 모드)
#                      ▼
#        ┌───────────────────────────┐
#        │  run_self_tests(False)    │ ── 수집 전 자동 사전 검증 (실패 시 즉시 중단)
#        └─────────────┬─────────────┘
#                      ▼
#        ┌───────────────────────────────────────────────────────────────┐
#        │  collect_all(workspace_root, target_dir, ...)                 │
#        ├───────────────────────────────────────────────────────────────┤
#        │  Step 0. _validate_target_dir()                               │
#        │          • 타겟 폴더가 워크스페이스 내부/상위/홈인지 안전 검증│
#        │                                                               │
#        │  Step 1. _clean_previous_managed_files()                      │
#        │          • 이전 MANIFEST.json 기록 파일 또는 고아 파일 정리   │
#        │                                                               │
#        │  Step 2. 수집 대상 후보 스캔 (os.walk 단계에서 노이즈 폴더 프루닝)│
#        │          ├── scan_workspace()                                 │
#        │          │     └── classify_workspace_file() (6대 관점 분류)  │
#        │          └── scan_global_ai_dirs()  (--no-global 아닐 때)     │
#        │                ├── _scan_claude_global()      (~/.claude)     │
#        │                └── _scan_antigravity_global() (~/.gemini)     │
#        │                                                               │
#        │  Step 3. 평탄화(Flat) 파일명 생성 및 복사                     │
#        │          ├── build_flat_filename()                            │
#        │          │     • _nfc() 유니코드 정규화 + `{category}__{경로}`│
#        │          │     • 36자/73자 UUID 디렉터리 앞 8자리 축약        │
#        │          │     • MAX_FLAT_FILENAME_BYTES(240B) UTF-8 절단     │
#        │          └── shutil.copy2() -> ~/central-docs/                │
#        │                                                               │
#        │  Step 4. 글로벌 AI 프롬프트 전수 추출 및 정제                 │
#        │          ├── extract_all_prompt_records()                     │
#        │          │     • Claude projects / hooks / history.jsonl      │
#        │          │     • Antigravity brain transcripts / history.jsonl│
#        │          │     • 서브에이전트·UDS·bash출력·제어명령·중복 제거 │
#        │          └── write_extracted_prompt_archives()                │
#        │                • _wrap_markdown_code_block() 동적 펜스 적용   │
#        │                • 3종 MD 아카이브 + 1종 JSONL 데이터셋 기록    │
#        │                                                               │
#        │  Step 5. 통합 목차 및 매니페스트 생성                         │
#        │          ├── generate_index_markdown() -> INDEX.md            │
#        │          │     • _to_file_uri() / _escape_md_table() 적용     │
#        │          └── JSON 직렬화               -> MANIFEST.json       │
#        └───────────────────────────────────────────────────────────────┘
#                      │
#                      ▼
#        [관점별 수집 통계 및 프롬프트 추출 요약 터미널 출력 후 종료]
#
# ==============================================================================
# [3. 전역 상수·변수 및 데이터 모델 명세 (VARIABLE SPECIFICATIONS)]
# ==============================================================================
#
# ┌──────────────────────────────┬─────────────────────────┬────────────────────────────────────────────────┐
# │ 변수 / 상수 / 모델명         │ 타입                    │ 설명 및 역할                                   │
# ├──────────────────────────────┼─────────────────────────┼────────────────────────────────────────────────┤
# │ DEFAULT_WORKSPACE_DIR        │ Path                    │ 기본 스캔 워크스페이스 경로 (~/githubs)        │
# │ DEFAULT_TARGET_DIR           │ Path                    │ 기본 중앙 수집 폴더 경로 (~/central-docs)      │
# │ CLAUDE_HOME                  │ Path                    │ 글로벌 Claude 설정/로그 루트 (~/.claude)       │
# │ GEMINI_HOME                  │ Path                    │ 글로벌 Gemini/Antigravity 루트 (~/.gemini)     │
# │ CODEX_HOME                   │ Path                    │ 글로벌 Codex CLI 루트 (~/.codex)               │
# │ CURSOR_HOME                  │ Path                    │ 글로벌 Cursor 루트 (~/.cursor)                 │
# │ LAUNCHD_LABEL                │ str                     │ macOS launchd 에이전트 식별자                  │
# │ LAUNCH_AGENTS_DIR            │ Path                    │ macOS LaunchAgents 경로 (~/Library/LaunchAgents)│
# │ LAUNCHD_LOGS_DIR             │ Path                    │ launchd 로그 저장 경로 (~/Library/Logs)        │
# │ CURSOR_QUERY_RE              │ re.Pattern[str]         │ Cursor 로그의 <user_query> 본문 추출 정규식    │
# │ CURSOR_TS_RE                 │ re.Pattern[str]         │ Cursor 로그의 <timestamp> 추출 정규식          │
# │ DECISION_DIGEST_SUBCATS      │ set[str]                │ 결정사항 통합 뷰(DECISIONS_INDEX) 포함 세부분류│
# │ LEGACY_PROJECT_ALIASES       │ dict[str, str]          │ 구 저장소명 -> 현 by-repo 저장소 경로 별칭 표  │
# │ HIERARCHY_LAYER_META         │ dict[str, tuple]        │ L0~L4 프롬프트·컨텍스트 계층 정의 및 폴더명 표 │
# │ HIERARCHY_REFERENCES         │ tuple[tuple, ...]       │ Chip Huyen 저서 및 핵심 논문 근거 인용 목록    │
# │ CHIP_HUYEN_REFERENCES        │ tuple[tuple, ...]       │ Chip Huyen 공식 책·GitHub·블로그·도구 링크 표  │
# │ HIERARCHY_LAYER_SPECS        │ dict[str, dict]         │ L0~L4 계층별 규약·충돌해소·작성 템플릿 명세    │
# │ MAX_FLAT_FILENAME_BYTES      │ int                     │ 평탄화 파일명 최대 UTF-8 바이트 수 (240)       │
# │ CATEGORY_META                │ dict[str, tuple]        │ 6대 수집 관점 코드 -> (표시 제목, 상세 설명)   │
# │ PROMPT_EXACT_NAMES           │ set[str]                │ 프롬프트 명세서로 즉시 분류할 파일명 집합      │
# │ AGENT_EXACT_NAMES            │ set[str]                │ AI 에이전트 지침/설정으로 분류할 파일명 집합   │
# │ DESIGN_DOC_NAMES             │ set[str]                │ 아키텍처·설계 문서로 분류할 마크다운 파일명    │
# │ DESIGN_CONFIG_NAMES          │ set[str]                │ 구현 컨벤션·린트·포매터 설정 파일명 집합       │
# │ OPS_SEC_EXACT_NAMES          │ set[str]                │ 운영·보안·인프라·CI/CD 설정 파일명 집합        │
# │ SECURITY_POLICY_NAMES        │ set[str]                │ OPS_SEC 중 'security-policy'로 세분화할 파일명 │
# │ ALLOWED_SKILL_HOOK_EXTS      │ set[str]                │ 스킬·커맨드·훅 폴더에서 수집 허용할 확장자     │
# │ EXCLUDED_DIR_NAMES           │ set[str]                │ 탐색에서 제외할 빌드/캐시/시스템 폴더명 집합   │
# │ EXTERNAL_NOISE_DIRS          │ set[str]                │ 외부 서적 예제·오픈소스 클론 등 노이즈 폴더명  │
# │ SECRET_FILE_NAMES            │ set[str]                │ 수집을 엄격히 차단할 시크릿/토큰 파일명 집합   │
# │ SECRET_SUFFIXES              │ tuple[str, ...]         │ 수집을 차단할 인증서·키·DB 캐시 확장자 튜플    │
# │ USER_REQUEST_RE              │ re.Pattern[str]         │ Antigravity 로그의 <USER_REQUEST> 본문 정규식  │
# │ UUID_DIR_RE                  │ re.Pattern[str]         │ 36자 표준 UUID 디렉터리명 식별 정규식          │
# │ BACKTICK_RUN_RE              │ re.Pattern[str]         │ 마크다운 펜스 충돌 방지용 연속 백틱 탐색 정규식│
# │ GENERATED_TS_LINE_RE         │ re.Pattern[str]         │ 생성 마크다운의 단일 갱신 일시 헤더 매칭 정규식│
# │ AUDIT_BASELINE_ROW_RE        │ re.Pattern[str]         │ COVERAGE_AUDIT 단조증가표 기준선 열 정규화 식  │
# │ PURE_PASTED_PLACEHOLDER_RE   │ re.Pattern[str]         │ 본문 없이 [Pasted text #N +M lines]만 있는 패턴│
# │ TRIVIAL_CLI_COMMANDS         │ set[str]                │ 프롬프트 추출 시 제외할 단순 CLI 명령어 집합   │
# │ SYSTEM_INTERRUPT_MARKERS     │ set[str]                │ 사용자 중단([Request interrupted...]) 마커 집합│
# │ INTERNAL_MESSAGE_PREFIXES    │ tuple[str, ...]         │ 서브에이전트/UDS/bash출력 내부 메시지 접두사   │
# │ REDACTION_CONFIG_PATH        │ Path                    │ 로컬 비공개 사용자 정의 마스킹 사전 JSON 경로  │
# │ PUBLIC_BLOCKED_FILENAMES     │ set[str]                │ 저작권·민감 원문 아티팩트 수집 차단 파일명 집합│
# │ PUBLIC_BLOCKED_PATH_TOKENS   │ tuple[str, ...]         │ 민감 스크래치·저작권 목차 브레인 경로 차단 토큰│
# │ SAFE_EMAIL_DOMAINS           │ tuple[str, ...]         │ 마스킹에서 제외할 공개·로컬 안전 이메일 도메인 │
# │ EMAIL_RE                     │ re.Pattern[str]         │ 개인 이메일 주소 탐지 및 비식별화 정규식       │
# │ REDACTION_PATTERNS           │ tuple[tuple, ...]       │ 시크릿·PII·Drive링크·사설IP·비속어 정화 패턴표 │
# │ SHOWCASE_MAX_MD_BYTES        │ int                     │ prompts/ 분할 마크다운 최대 바이트 상한(380KB) │
# │ TRAJECTORY_MAX_TOOL_OUTPUT_CHARS │ int                 │ L4 실행 궤적 도구 출력 요약 최대 문자 수(1200) │
# │ TRAJECTORY_MAX_ARG_CHARS     │ int                     │ L4 실행 궤적 비명령 도구 인자 요약 상한(600)   │
# │ READ_ONLY_BULK_TOOLS         │ set[str]                │ 본문 덤프 대신 1줄 요약할 대용량 읽기 도구 집합│
# │ CollectedItem                │ @dataclass              │ 수집된 개별 파일의 메타데이터 및 원본 매핑 모델│
# │ PromptRecord                 │ @dataclass              │ 추출된 단일 사용자 프롬프트의 시계열·출처 모델 │
# │ TrajectoryEvent              │ @dataclass              │ L4 세션 대화·생성 프롬프트·도구 실행 1스텝 모델│
# └──────────────────────────────┴─────────────────────────┴────────────────────────────────────────────────┘
#
# ==============================================================================
# [4. 함수 명세 요약표 (FUNCTION SPECIFICATIONS)]
# ==============================================================================
#
# ┌─────────────────────────────────────────────┬───────────────────────────────────────────────────────────┐
# │ 함수 시그니처                               │ 핵심 역할 요약                                            │
# ├─────────────────────────────────────────────┼───────────────────────────────────────────────────────────┤
# │ _nfc(text) -> str                           │ macOS NFD/NFC 유니코드 차이를 NFC(완성형)로 일관 정규화   │
# │ is_secret_or_blocked(path) -> bool          │ 시크릿·저작권·민감 스크래치 및 캐시/백업 파일 여부 판별   │
# │ load_custom_redaction_rules(path) -> list   │ 로컬 비공개 JSON 사전에서 제3자실명·기업명 치환 규칙 로드 │
# │ _mask_home_username(text) -> str            │ 로컬 OS 계정명 및 홈 절대경로를 공개 안전 형태로 정규화   │
# │ sanitize_public_text(text, ...) -> str      │ 다계층 법적위험·개인정보·시크릿·비속어 텍스트 정화 필터   │
# │ _sanitize_json_value(val, ...) -> object    │ JSON/JSONL 구조를 깨뜨리지 않고 내부 문자열만 재귀 정화   │
# │ sanitize_collected_file(...) -> None        │ 확장자별로 원본 무수정 상태에서 수집 사본만 정화 기록     │
# │ should_skip_path(path, root) -> bool        │ 제외 대상 디렉터리(EXCLUDED_DIR_NAMES) 하위 경로인지 판별 │
# │ detect_project_name(path, root) -> str      │ 워크스페이스 파일의 소속 프로젝트명(예: freeride/...) 추론│
# │ build_flat_filename(...) -> str             │ 출처가 드러나는 240B 이하 평탄화 파일명 생성 및 UUID 축약 │
# │ classify_workspace_file(...) -> tuple|None  │ 워크스페이스 파일을 6대 관점(category, subcategory) 분류  │
# │ scan_workspace(...) -> list                 │ 워크스페이스 전체 순회(노이즈 폴더 프루닝) 및 후보 반환   │
# │ _scan_claude_global() -> list               │ ~/.claude 내 글로벌 지침·스탠드업·플랜·스킬·훅 스캔       │
# │ _scan_antigravity_global() -> list          │ ~/.gemini 내 설정·전역규칙·히스토리·브레인 아티팩트 스캔  │
# │ _scan_codex_global() -> list                │ ~/.codex 내 세션 인덱스 및 커스텀 스킬 스캔               │
# │ _scan_cursor_global() -> list               │ ~/.cursor 내 에이전트·스킬·프로젝트 규칙 스캔             │
# │ scan_global_ai_dirs() -> list               │ Claude/Antigravity/Codex/Cursor 글로벌 디렉터리 통합 스캔 │
# │ _read_sqlite_readonly(db_path, query)->list │ SQLite DB를 읽기 전용 URI 모드로 안전 조회                │
# │ _extract_codex_text(content) -> str         │ Codex userMessage/response_item content에서 텍스트 추출   │
# │ _normalize_cursor_project_slug(slug) -> str │ Cursor 프로젝트 폴더 슬러그를 ~/... 경로로 정규화         │
# │ _parse_timestamp(raw_ts, mtime) -> tuple    │ ms/sec/ISO 타임스탬프를 ('YYYY-MM-DD HH:MM:SS', float)변환│
# │ _normalize_project_label(raw_proj) -> str   │ 절대 경로의 홈 디렉터리(/Users/...)를 ~/ 로 축약          │
# │ _extract_user_text_from_claude_message()    │ Claude user 이벤트에서 tool_result 제외한 순수 텍스트 추출│
# │ extract_all_prompt_records() -> list        │ 모든 AI 채널에서 사용자 프롬프트 전수 추출·정제·중복 제거 │
# │ _merge_prompt_records(...) -> list          │ 라이브·승계 프롬프트 레코드 시간창 중복 제거 및 결정적병합│
# │ _write_text_atomic_if_changed(...) -> bool  │ 임시파일+os.replace 원자적 텍스트 기록(동일 시 생략)      │
# │ _copy_file_atomic_if_changed(...) -> bool   │ 임시파일+os.replace 원자적 바이너리 복사(동일 시 생략)    │
# │ _prune_stale_tree(root_dir, keep) -> None   │ 관리 디렉터리 내 비활성 잔여 파일·심링크·빈 폴더 정리     │
# │ compute_sha256(path) -> str                 │ 파일 내용의 SHA-256 해시 앞 16자리 계산                   │
# │ format_size(num_bytes) -> str               │ 바이트 크기를 B / KB / MB 단위 문자열로 변환              │
# │ _to_file_uri(path_or_str) -> str            │ 공백 등이 포함된 경로를 안전한 CommonMark file:// URI 변환│
# │ _escape_md_table(text) -> str               │ 마크다운 테이블 셀 내부의 파이프(|) 및 개행 문자 이스케이프│
# │ _wrap_markdown_code_block(text, lang)->list │ 본문 내 백틱 개수에 맞춰 외곽 코드블록 펜스 길이 동적 결정│
# │ write_codex_memories_goals_archive() ->list │ ~/.codex SQLite 메모리·목표 테이블을 마크다운으로 추출    │
# │ write_extracted_prompt_archives() -> list   │ 추출된 프롬프트로 4종 마크다운 아카이브 + 1종 JSONL 생성  │
# │ _write_jsonl_records(path, recs) -> int     │ PromptRecord 리스트를 UTF-8 JSONL 파일로 기록·크기 반환   │
# │ _write_chunked_tool_months(...) -> list     │ 도구별 프롬프트를 380KB 이하 월·파트 분할 마크다운 기록   │
# │ write_public_prompts_showcase(...) -> Path  │ GitHub 웹 즉시 열람용 prompts/ 쇼케이스(MD+JSONL) 생성    │
# │ _summarize_tool_call_args(...) -> str       │ L4 도구 호출 인자를 명령·경로 중심의 경량 요약으로 정규화 │
# │ _summarize_tool_output(...) -> str          │ L4 도구 실행 출력을 읽기생략·앞뒤요약+SHA256으로 압축     │
# │ load_existing_trajectory_events(...) ->dict │ 직전 trajectories/data/*.jsonl 승계 로드(Append-only)     │
# │ extract_all_trajectory_events(...) -> dict  │ Antigravity·Claude 주 세션의 응답·생성프롬프트·실행 추출  │
# │ write_session_trajectory_archives(...)      │ trajectories/ 분할 MD·JSONL·인덱스 및 저장소별 매핑 생성  │
# │ _resolve_repo_bucket(...) -> str            │ 수집 항목·프롬프트를 by-repo/<저장소> 표준 버킷으로 귀속  │
# │ classify_hierarchy_layer(...) -> str        │ 수집 항목을 L0~L4 프롬프트·컨텍스트 계층으로 분류         │
# │ load_existing_prompt_records(path) -> list  │ 기존 JSONL 프롬프트 로드 (원본 TTL 삭제 대비 영구 보존)   │
# │ extract_git_commit_logs(ws_root) -> dict    │ 워크스페이스 전체 Git 저장소의 수동/AI 커밋 이력 추출     │
# │ write_by_repo_structure_and_decisions_index │ L0~L4 by-repo/ 트리·GIT_LOG·DECISIONS_INDEX.md 생성       │
# │ _link_or_copy(src, dst) -> None             │ 동일 파일시스템 하드링크(실패 시 copy2)로 레이어 파일 배치│
# │ write_references_directory(target_dir)      │ references/ 디렉터리(저작권 준수·Chip Huyen·논문) 생성    │
# │ write_prompt_hierarchy_directory(...)       │ prompt-hierarchy/ 5계층(SPEC·INDEX·템플릿) 디렉터리 생성  │
# │ write_prompt_hierarchy_markdown(...) ->Path │ L0~L4 프롬프트 계층 인덱스 및 논문 근거 문서 생성         │
# │ generate_coverage_audit_markdown(...)       │ 누락 감사 리포트(COVERAGE_AUDIT.md) 및 단조증가 검증      │
# │ commit_local_git_snapshot(...) -> bool      │ ~/central-docs 로컬 Git 스냅샷 커밋 및 선택 push          │
# │ send_macos_notification(title, msg) -> None │ 경고/실패 시 macOS 네이티브 알림 전송(--notify)           │
# │ install_launchd_agent(...) -> Path          │ macOS LaunchAgent plist 생성 및 launchctl 등록            │
# │ uninstall_launchd_agent() -> bool           │ macOS LaunchAgent 해제 및 plist 파일 제거                 │
# │ print_launchd_status() -> int               │ macOS LaunchAgent 등록 상태 및 최근 로그 출력             │
# │ generate_index_markdown(...) -> Path        │ 카테고리/프로젝트/저장소 통계 및 링크가 담긴 INDEX.md 생성│
# │ _validate_target_dir(ws_root, target_dir)   │ 타겟 폴더가 워크스페이스 내부/상위/홈인지 안전 검증       │
# │ _clean_previous_managed_files(...)          │ 재수집 전 이전 MANIFEST 기준 파일 또는 고아 파일 정리     │
# │ collect_all(...) -> tuple                   │ 스캔·복사·프롬프트 추출·인덱스 생성을 총괄하는 파이프라인 │
# │ run_keyword_search(target_dir, keyword)     │ MANIFEST.json 및 프롬프트 데이터셋에서 키워드 검색 출력   │
# │ run_self_tests(verbose) -> None             │ test_central_docs_collector.py 단위/통합 테스트 실행      │
# │ build_arg_parser() -> ArgumentParser        │ CLI 옵션 파서 구성 및 반환                                │
# │ main() -> None                              │ 프로그램 진입점 (인자 해석 -> 테스트/검색/수집 실행)      │
# └─────────────────────────────────────────────┴───────────────────────────────────────────────────────────┘
# ==============================================================================
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

# ==============================================================================
# [섹션 1] 사용자 설정 (USER CONFIGURATION)
#   - 수집 대상 파일을 추가/제외하고 싶을 때 이 섹션의 상수만 수정하면 됩니다.
# ==============================================================================

# 1-1. 기본 디렉터리 경로 및 파일명 바이트 상한
DEFAULT_WORKSPACE_DIR: Path = Path.home() / "githubs"                  # 스캔할 기본 워크스페이스 (~/githubs)
DEFAULT_TARGET_DIR: Path = DEFAULT_WORKSPACE_DIR.parent / "central-docs"  # 평탄 수집 대상 폴더 (~/central-docs)
CLAUDE_HOME: Path = Path.home() / ".claude"                            # Claude Code 글로벌 홈 경로
GEMINI_HOME: Path = Path.home() / ".gemini"                            # Gemini / Antigravity 글로벌 홈 경로
CODEX_HOME: Path = Path.home() / ".codex"                              # Codex CLI 글로벌 홈 경로
CURSOR_HOME: Path = Path.home() / ".cursor"                            # Cursor 글로벌 홈 경로
LAUNCHD_LABEL: str = "com.coralstay.central-docs"                      # macOS launchd 백그라운드 에이전트 라벨
LAUNCH_AGENTS_DIR: Path = Path.home() / "Library" / "LaunchAgents"     # macOS 사용자 LaunchAgents 디렉터리
LAUNCHD_LOGS_DIR: Path = Path.home() / "Library" / "Logs"              # launchd 실행 로그 저장 경로
MAX_FLAT_FILENAME_BYTES: int = 240                                     # macOS APFS 255B 제한 대응 안전 상한

# 1-2. 6대 수집 관점(Category) 정의
#   - Key  : 평탄화 파일명 접두사(`{category}__...`)로 사용되는 관점 코드
#   - Value: (INDEX.md 및 터미널에 표시할 관점 제목, 관점 상세 설명)
CATEGORY_META: dict[str, tuple[str, str]] = {
    "decision": (
        "🧭 의사결정 (Decisions & ADR)",
        "프로젝트 진행 중 확정된 아키텍처·기술·정책 의사결정 및 시행착오(Dead-end) 기록",
    ),
    "prompt": (
        "💬 프롬프트 & 대화 기록 (Prompts)",
        "Claude, Antigravity, Gemini 등에 입력한 모든 프롬프트 히스토리·명세·스탠드업 및 추출 아카이브",
    ),
    "agent": (
        "🤖 AI 에이전트 & Antigravity",
        "Claude, Antigravity, Gemini, Agents 지침·플랜·브레인 산출물 및 규칙 설정",
    ),
    "skill": (
        "🧩 Skill · Command · Hook",
        "에이전트 스킬, 슬래시 커맨드, Git/에이전트 훅 스크립트 및 정책 계약",
    ),
    "design": (
        "📐 설계 & 구현 (Design & Impl)",
        "소프트웨어 요구사항·아키텍처 설계서·구조 문서·다이어그램 및 구현 컨벤션 설정",
    ),
    "ops-sec": (
        "🛡️ 운영 & 보안 (Ops & Security)",
        "보안 스캔·시크릿 가드레일·인프라·컨테이너·CI/CD·품질 게이트 정책 및 설정",
    ),
}

# 1-3. 관점별 수집 대상 파일명 규칙
# (1) 프롬프트 명세서로 분류할 파일명
PROMPT_EXACT_NAMES: set[str] = {
    "PROMPT_SPEC.md",
    "PROMPTS.md",
    "refined_prompt_spec.md",
}

# (2) AI 에이전트 지침 및 에이전트 훅 설정 파일명
AGENT_EXACT_NAMES: set[str] = {
    "CLAUDE.md",
    "GEMINI.md",
    "AGENTS.md",
    "AI_AGENT_INTERFACE.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".claude-code-agile-hooks.json",
    ".claude-code-agile-hooks.json.example",
    ".claude-rails.json",
    "settings.hooks.json",
}

# (3) 아키텍처·설계·구현 가이드 마크다운 문서명
DESIGN_DOC_NAMES: set[str] = {
    "PROJECT_STRUCTURE.md",
    "ARCHITECTURE.md",
    "DATABASE_SYSTEMS.md",
    "EXTERNAL_LIBRARIES.md",
    "CHEATSHEET.md",
    "PRACTICE_GUIDE.md",
    "PRACTICAL_VIM_MAP.md",
    "JETBRAINS_VIM_KEYMAP_PRACTICE.md",
    "ADVANCED.md",
    "BUILD.md",
}

# (4) 코드 구현 컨벤션·린터·포매터·다이어그램 테마 설정 파일명 (비-MD 포함)
DESIGN_CONFIG_NAMES: set[str] = {
    ".editorconfig",
    ".rubocop.yml",
    ".shellspec",
    "pyproject.toml",
    "ruff.toml",
    "mermaid-theme.json",
}

# (5) 운영·보안·인프라·컨테이너·릴리즈·품질 게이트 설정 파일명 (비-MD 포함)
OPS_SEC_EXACT_NAMES: set[str] = {
    # 보안 정책 및 취약점/시크릿 스캐너 설정
    "SECURITY.md",
    ".gitleaks.toml",
    ".trivy.yaml",
    ".trivy.yml",
    ".checkov.yaml",
    ".checkov.yml",
    # 인프라 / 컨테이너 / 품질 게이트 / 릴리즈 설정
    "RELEASE.md",
    ".pre-commit-config.yaml",
    ".pre-commit-config.yml",
    ".tflint.hcl",
    ".terraform-docs.yml",
    "infracost.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yaml",
    "compose.yml",
    "Dockerfile",
    ".goreleaser.yml",
    ".goreleaser.yaml",
    ".tool-versions",
    "layout.yaml",
    "dependabot.yml",
    "dependabot.yaml",
    "labeler.yml",
    "Makefile",
    ".env.example",
}

# (6) OPS_SEC_EXACT_NAMES 중 세부 분류를 'security-policy'로 지정할 보안 파일명
SECURITY_POLICY_NAMES: set[str] = {
    "SECURITY.md",
    ".gitleaks.toml",
    ".trivy.yaml",
    ".trivy.yml",
    ".checkov.yaml",
    ".checkov.yml",
}

# (7) 스킬(skills)·커맨드(commands)·훅(hooks) 디렉터리 내부에서 수집 허용할 확장자
ALLOWED_SKILL_HOOK_EXTS: set[str] = {
    ".md", ".json", ".yaml", ".yml", ".toml",
    ".py", ".sh", ".zsh", ".bash", ".js", ".ts",
}

# 1-4. 스캔 제외 폴더 (빌드 산출물, 가상환경, 캐시, 내부 런타임 폴더 등)
EXCLUDED_DIR_NAMES: set[str] = {
    ".git", "node_modules", ".venv", "venv", "dist", "build", ".next",
    ".ruff_cache", ".pytest_cache", "__pycache__", ".idea", ".vscode",
    ".locks", ".tla-tools", "central-docs", ".system_generated",
    ".user_uploaded", "scratch", "backups", "cache", "file-history",
    "hooks-logs", "paste-cache", "session-env", "sessions",
    "shell-snapshots", "conversations", "annotations", "implicit",
    "presence", "crashes", "log", "updater", "builtin", "lib", "bin",
}

# 외부 서적 샘플 코드·외부 오픈소스 클론(fzf)·벤더 레퍼런스·.opensource 링크 등 엔지니어링 의사결정과 무관한 폴더명
EXTERNAL_NOISE_DIRS: set[str] = {
    "references", "practice", "tlpi-dist", "official_sources", "contents", "fzf", "opensource", ".opensource",
}

# 1-5. 보안 차단 규칙 (절대 수집하지 않는 실제 환경변수·토큰·인증서·DB 캐시)
SECRET_FILE_NAMES: set[str] = {  # ---- 1
    ".env", ".env.local", ".env.development", ".env.production",
    "credentials.json", "token.json", ".claude.json",
    "antigravity-oauth-token", "jetski-standalone-oauth-token",
    "stats-cache.json",
}

SECRET_SUFFIXES: tuple[str, ...] = (
    ".pem", ".key", ".p12", ".pfx", ".bak", ".coverage",
    ".db", ".db-shm", ".db-wal", ".pb", ".pbtxt", ".lock",
)

# 1-6. 프롬프트 추출·경로 정규화·마크다운 렌더링용 패턴/필터 상수
USER_REQUEST_RE: re.Pattern[str] = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
CURSOR_QUERY_RE: re.Pattern[str] = re.compile(r"<user_query>\s*(.*?)\s*</user_query>", re.DOTALL)
CURSOR_TS_RE: re.Pattern[str] = re.compile(r"<timestamp>\s*(.*?)\s*</timestamp>", re.DOTALL)
UUID_DIR_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
BACKTICK_RUN_RE: re.Pattern[str] = re.compile(r"`+")
GENERATED_TS_LINE_RE: re.Pattern[str] = re.compile(
    r"^(- \*\*(?:최종 갱신|추출 일시|검증 일시|갱신 일시|최종 스냅샷)\*\*: `)[^`]+(`)$",
    re.MULTILINE,
)
AUDIT_BASELINE_ROW_RE: re.Pattern[str] = re.compile(
    r"^(\| (?:총 수집 파일|핵심 결정·메모리·규칙·플랜|영구 보존 프롬프트 \(Append-only\)) \| )"
    r"[^|]+( \| [^|]+ \| )[^|]+( \| [^|]+ \|)$",
    re.MULTILINE,
)
PURE_PASTED_PLACEHOLDER_RE: re.Pattern[str] = re.compile(r"^\[Pasted text #\d+ \+\d+ lines\]$")

# 프롬프트 아카이브에서 제외할 단순 CLI 상태조회/세션제어 명령어
TRIVIAL_CLI_COMMANDS: set[str] = {
    "/exit", "/quit", "exit", "quit",
    "/usage", "/model", "/clear", "/help", "/status",
    "/login", "/logout", "/compact", "/config", "/cost",
    "/effort", "/permissions", "/quota", "/rate-limit-options",
    "/resume", "/rewind", "/statusline", "/terminal-setup",
    "/upgrade", "/agents", "/list-agents", "/auto-mode-setup",
    "/feedback", "/routines",
}

# 사용자 중단(Esc/Ctrl+C) 시 자동 기록되는 시스템 마커
SYSTEM_INTERRUPT_MARKERS: set[str] = {
    "[Request interrupted by user]",
    "[Request interrupted by user for tool use]",
}

# 서브에이전트 핸드백·UDS 소켓 통신·Bash 표준출력 등 내부 메시지 접두사 (인간 프롬프트에서 제외)
INTERNAL_MESSAGE_PREFIXES: tuple[str, ...] = (
    "<local-command",
    "<command-name>",
    "<agent-message",
    "<task-notification",
    "<system-reminder",
    "<SYSTEM_MESSAGE>",
    "<cross-session-message",
    "<bash-stdout>",
    "<bash-stderr>",
    "The following is the Codex agent history",
    "<environment_context>",
    "<permissions instructions>",
    "<INSTRUCTIONS>",
    "<collaboration_mode>",
    "# AGENTS.md instructions for ",
)

# 1-6b. 공개 대비 법적위험·개인정보·저작권·보안 다계층 정화 필터 설정  # ---- 2
REDACTION_CONFIG_PATH: Path = Path.home() / ".config" / "coralstay" / "central-docs-redaction.json"

PUBLIC_BLOCKED_FILENAMES: set[str] = {
    "books_overview_and_tocs.md",
    "books_overview_and_tocs.md.metadata.json",
    "deep_people_science_mine.md",
    "clean_timeline_exact_lines.md",
    "central-docs-redaction.json",
    "patterns.sh",
    "biblio_lookup_cache.json",
    "local_pdf_colophons.json",
    "verified_234_results.json",
}

PUBLIC_BLOCKED_PATH_TOKENS: tuple[str, ...] = (
    "cbfbdc01",
    "771eb024",
    "subagent_outputs",
)

SAFE_EMAIL_DOMAINS: tuple[str, ...] = (
    "users.noreply.github.com",
    "example.com",
    "example.org",
    "local",
    "localhost",
    "coralstay.dev",
    "anthropic.com",
)

EMAIL_RE: re.Pattern[str] = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "API_SECRET",
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|GOCSPX-[0-9A-Za-z\-_]{20,}"
            r"|sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}"
            r"|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,}|glpat-[A-Za-z0-9\-_]{20,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "URL_BASIC_AUTH",
        re.compile(r"(https?://)([^/\s:@\"'`]+):([^/\s@\"'`]+)@"),
        r"\1[REDACTED_AUTH]@",
    ),
    (
        "BEARER_JWT",
        re.compile(r"\bBearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
        "Bearer [REDACTED_JWT]",
    ),
    (
        "GENERIC_KEY_ASSIGN",
        re.compile(
            r"((?:SonarCloud\s+|이슈\s*)?\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|key)\s*[:=]\s*['\"]?)"
            r"[A-Za-z0-9_\-]{18,}(['\"]?)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_KEY]\2",
    ),
    (
        "GDRIVE_PRIVATE_URL",
        re.compile(r"https?://drive\.google\.com/(?:file/d/|drive/folders/|open\?id=)[A-Za-z0-9_\-]+(?:/[^\s)\"'>\]]*)?"),
        "[REDACTED_GDRIVE_URL]",
    ),
    (
        "GDRIVE_ENV_ID",
        re.compile(r"\b(GOOGLE_DRIVE_FOLDER_ID\s*=\s*['\"]?)[A-Za-z0-9_\-]{15,}(['\"]?)"),
        r"\1[REDACTED_DRIVE_ID]\2",
    ),
    (
        "PII_RRN",
        re.compile(r"(?<!\d)\d{6}-[1-8]\d{6}(?!\d)"),
        "[REDACTED_RRN]",
    ),
    (
        "PII_PHONE",
        re.compile(r"(?<!\d)01[016789]-\d{3,4}-\d{4}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
    (
        "PII_CERT_NO",
        re.compile(r"\b(?:\d{4}-\d{3}-\d{4}-\d{3}|[A-Z0-9]{4}-[A-Z0-9]{5}-[A-Z0-9]{4,5}(?:-[A-Z0-9]{3,5})?|ADsP-\d{4,}|SQLD-\d{4,})\b"),
        "[REDACTED_CERT_NO]",
    ),
    (
        "PRIVATE_IPV4",
        re.compile(r"(?<![\d.])(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d./])"),
        "[PRIVATE_IP]",
    ),
    (
        "HARDWARE_MAC",
        re.compile(r"\b(?!(?:00(?::00){5}|ff(?::ff){5})\b)(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{1,2}\b"),
        "[REDACTED_MAC]",
    ),
    (
        "UTM_VM_UUID",
        re.compile(
            r"\b(utmctl\s+(?:status|start|stop|suspend|resume|delete|clone|ip-address)\s+)"
            r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_VM_UUID]",
    ),
    (
        "PROFANITY",
        re.compile(r"(?:\uc528\ubc1c|\uc2dc\ubc1c|\uc528\ubc14|\ubcd1\uc2e0|\uac1c\uc0c8\ub07c|\uc886\uac19[\uac00-\ud7a3]*|\uc886)"),
        "[감정표현_정제]",
    ),
)

# DECISIONS_INDEX.md 및 by-repo/<저장소>/decisions/에 모을 핵심 의사결정·규칙·메모리·플랜·마찰 세부분류
DECISION_DIGEST_SUBCATS: set[str] = {
    "backlog-decision",
    "decision-index",
    "architecture-decision",
    "adr",
    "lesson-learned",
    "backlog-draft",
    "claude-project-memory",
    "claude-plan",
    "antigravity-global-rule",
    "agent-rule",
    "cursor-project-rule",
    "codex-memory-goal",
    "dead-end-registry",
    "bounty-board",
    "dead-rules-audit",
}

# 과거 이름 변경된 구 저장소 경로 슬러그 -> 현재 by-repo/<저장소> 표준 경로 매핑
LEGACY_PROJECT_ALIASES: dict[str, str] = {
    "EasyEnv": "dev-tools/dev-toolchain",
    "langtoolchain": "dev-tools/dev-toolchain",
    "git-format": "coralstay-software-factory/coding-agent-git-commit-tool",
    "git-trail": "coralstay-software-factory/coding-agent-git-commit-tool",
    "claude-rails": "coralstay-software-factory/claude-code-agile-hooks",
    "aws-launcher": "freeride/devOps-LifeCycle",
    "gdrive-book-markdown-pipeline": "freeride/doctree",
    "pdf-to-markdown": "freeride/doctree",
    "doctree": "freeride/doctree",
    "react-next-spring-postgresql-terraform-aws": "toy-project/react-next-spring-postgresql-terraform-aws",
    "simple-react-spring-web": "toy-project/react-next-spring-postgresql-terraform-aws",
    "stoneCpp": "freeride/handcrafted-cpp",
    "jls": "freeride/handcrafted-java",
    "ebpf-wire-to-code-tracer": "dev-tools/ebpf-wire-to-code-tracer",
}



# 1-7. L0~L4 프롬프트 · 컨텍스트 계층구조 정의 (Instruction & Context Hierarchy)  # ---- 3
#   - Key  : 계층 코드 ('L0-system-policy' .. 'L4-execution-trace')
#   - Value: (폴더명, 표시 제목, 우선순위/역할 설명, 핵심 문헌 근거 요약)
HIERARCHY_LAYER_META: dict[str, tuple[str, str, str, str]] = {
    "L0-system-policy": (
        "00-L0-system-policy",
        "🛡️ L0 · System / Constitution (최상위 불변 정책 · 전역 규칙)",
        "하위 지시가 절대 덮어쓸 수 없는 전역 소유권 규칙, 보안 정책, CI/운영 가드레일",
        "Wallace et al. (2024, arXiv:2404.13208) Privileged System Tier; Chip Huyen (2025, Ch.5) System Prompt & Instruction Hierarchy",
    ),
    "L1-repo-context": (
        "01-L1-repo-context",
        "🏛️ L1 · Developer Spec & Long-Term Memory (저장소 규범 · ADR · 장기 메모리)",
        "프로젝트 지침(CLAUDE.md/AGENTS.md), ADR, 설계서, 프로젝트 장기 메모리, 워크스페이스 SSOT(.tsv)",
        "Chip Huyen (2025, Ch.5-6) Separating Prompts from Code & Memory; Packer et al. (2023, arXiv:2310.08560) Core/Archival Memory",
    ),
    "L2-skills-tools": (
        "02-L2-skills-tools",
        "🧩 L2 · Skills · Commands · Hooks (재사용 프롬프트 카탈로그 & 도구 스키마)",
        "파라미터화된 스킬(SKILL.md), 슬래시 커맨드, 훅 스크립트, 커스텀 에이전트 정의",
        "Chip Huyen (2025, Ch.5) Prompt Catalog & Versioning; Chen et al. (2025, arXiv:2503.02400) Promptware Engineering",
    ),
    "L3-intent-prompts": (
        "03-L3-intent-prompts",
        "💬 L3 · User Intent & Working Plans (사용자 프롬프트 · 실행 계획 · 태스크)",
        "4대 AI 도구 사용자 프롬프트(영구 병합), 플랜, Antigravity 브레인 산출물, 백로그 태스크·초안",
        "Wallace et al. (2024) User Message Tier; Schulhoff et al. (2024, arXiv:2406.06608) Prompt Taxonomy; Anthropic (2025)",
    ),
    "L4-execution-trace": (
        "04-L4-execution-trace",
        "🔎 L4 · Execution Trace & Evidence (Git 커밋 · 실행 궤적 · 시행착오 · 감사 로그)",
        "수동·AI Git 커밋 이력(서명·트레일러), Dead-end 레지스트리, 바운티, 스탠드업, 파이프라인·누락 감사 로그",
        "Bouzenia & Pradel (2025, arXiv:2506.18824) Thought-Action-Result Trajectories; Mei et al. (2025, arXiv:2507.13334)",
    ),
}

# 프롬프트 · 컨텍스트 계층구조의 책/논문/엔지니어링 근거 목록
HIERARCHY_REFERENCES: tuple[tuple[str, str, str, str], ...] = (
    (
        "Chip Huyen (O'Reilly, 2025)",
        "AI Engineering: Building Applications with Foundation Models (Ch.5 Prompt Engineering & Ch.6 RAG and Agents)",
        "https://www.oreilly.com/library/view/ai-engineering/9781098166298/",
        "System vs User Prompt 분리, Instruction Hierarchy(OpenAI 2024 인용), 위치 편향(Lost in the Middle), 프롬프트 카탈로그·버전 관리, 에이전트 메모리 계층 제시",
    ),
    (
        "Wallace et al. (OpenAI, 2024)",
        "The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions (arXiv:2404.13208)",
        "https://arxiv.org/abs/2404.13208",
        "System > User > Tool Output 권한 계층 정립 — 하위 계층 입력이 상위 정책을 덮어쓰지 못하도록 모델·설계 수준 계층화",
    ),
    (
        "Liu et al. (Stanford/UC Berkeley, 2023 / TACL 2024)",
        "Lost in the Middle: How Language Models Use Long Contexts (arXiv:2307.03172)",
        "https://arxiv.org/abs/2307.03172",
        "긴 컨텍스트 중간 구간 정보 유실(U자형 주의 곡선) 실증 — 핵심 규칙(L0)·현재 의도(L3)를 평탄 덤프가 아닌 계층 경계로 분리해야 하는 근거",
    ),
    (
        "Packer et al. (UC Berkeley, 2023)",
        "MemGPT: Towards LLMs as Operating Systems (arXiv:2310.08560)",
        "https://arxiv.org/abs/2310.08560",
        "OS 가상 메모리 비유 기반 Core Memory(L1) / Working Context(L3) / Recall·Archival Storage(L4) 계층 메모리 모델 제시",
    ),
    (
        "Schulhoff et al. (UMD/OpenAI/Stanford/Microsoft, 2024)",
        "The Prompt Report: A Systematic Survey of Prompt Engineering Techniques (arXiv:2406.06608)",
        "https://arxiv.org/abs/2406.06608",
        "1,565편 체계적 문헌 조사 기반 33개 표준 용어 및 58종 프롬프팅 기법 분류체계(Taxonomy) 정립",
    ),
    (
        "Chen et al. (2025, ACM TOSEM)",
        "Promptware Engineering: Software Engineering for Prompt-Enabled Systems (arXiv:2503.02400)",
        "https://arxiv.org/abs/2503.02400",
        "프롬프트를 일급 소프트웨어 산출물(Promptware)로 보고 요구사항·설계·테스트·버전 진화 수명주기 적용 제안",
    ),
    (
        "Bouzenia & Pradel (CISPA/Stuttgart, 2025, ASE)",
        "Understanding Software Engineering Agents: A Study of Thought-Action-Result Trajectories (arXiv:2506.18824)",
        "https://arxiv.org/abs/2506.18824",
        "코딩 에이전트의 Thought-Action-Result 궤적(Trajectory) 통합 로그 형식 및 성공/실패 안티패턴 실증 분석",
    ),
    (
        "Mei et al. (2025)",
        "A Survey of Context Engineering for Large Language Models (arXiv:2507.13334)",
        "https://arxiv.org/abs/2507.13334",
        "단일 프롬프트에서 전체 컨텍스트 페이로드(규칙·도구·메모리·실행 궤적) 공학으로의 패러다임 전환 정식화",
    ),
    (
        "Anthropic Applied AI (2025)",
        "Effective Context Engineering for AI Agents",
        "https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents",
        "Context Rot 대응을 위한 고신호 토큰 선별, 시스템 프롬프트 구획화(L0), 구조화 노트(L3), 컴팩션·서브에이전트 패턴 제시",
    ),
)


# Chip Huyen 공식 링크 전수 목록 (저서 · GitHub 동반 저장소 · 블로그 · Ch.5 추천 가이드/보안 도구)  # ---- 4
CHIP_HUYEN_REFERENCES: tuple[tuple[str, str, str, str], ...] = (
    (
        "도서 · 공식 허브",
        "Chip Huyen — Books Landing Page",
        "https://huyenchip.com/books",
        "AI Engineering(2025), Designing Machine Learning Systems(2022), Machine Learning Interviews 공식 소개 페이지",
    ),
    (
        "도서 · O'Reilly",
        "AI Engineering: Building Applications with Foundation Models (O'Reilly, 2025, ISBN 9781098166298)",
        "https://www.oreilly.com/library/view/ai-engineering/9781098166298/",
        "Ch.5 Prompt Engineering(System/User 분리, Instruction Hierarchy, 위치 편향, 프롬프트 카탈로그·버전 관리) 및 Ch.6 RAG and Agents(메모리·도구·계획)",
    ),
    (
        "도서 · 공식 GitHub",
        "chiphuyen/aie-book — AI Engineering 공식 동반 저장소",
        "https://github.com/chiphuyen/aie-book",
        "책 집필 시 수집한 참고 문헌, 챕터별 요약, 프레임워크, 커뮤니티 학습 자료 공식 저장소",
    ),
    (
        "도서 · 챕터별 참고자료",
        "chiphuyen/aie-book/resources.md — 챕터별 큐레이션 논문·가이드·보안 도구 목록",
        "https://github.com/chiphuyen/aie-book/blob/main/resources.md",
        "Ch.5 Prompt Engineering 가이드(Anthropic/Brex), Instruction Hierarchy·Prompt Injection 논문, PyRIT/Garak 등 방어 도구 수록",
    ),
    (
        "도서 · 챕터 요약",
        "chiphuyen/aie-book/chapter-summaries.md — 전 챕터 핵심 요약",
        "https://github.com/chiphuyen/aie-book/blob/main/chapter-summaries.md",
        "Prompt Anatomy(Task Description / Examples / Task Input), Robustness, RAG, Agents, Evaluation 요약",
    ),
    (
        "블로그 · 전체 아카이브",
        "Chip Huyen Blog Archive",
        "https://huyenchip.com/blog/",
        "AI Engineering · MLOps · LLM 프로덕션 에세이 전체 아카이브",
    ),
    (
        "블로그 · 에이전트 (2025)",
        "Agents (2025-01-07)",
        "https://huyenchip.com/2025/01/07/agents.html",
        "AI 에이전트 핵심 구조(Tools · Planning · Memory), 실패 모드 및 멀티스텝 평가 프레임워크",
    ),
    (
        "블로그 · 플랫폼 (2024)",
        "Building A Generative AI Platform (2024-07-25)",
        "https://huyenchip.com/2024/07/25/genai-platform.html",
        "엔터프라이즈 GenAI 플랫폼 계층(컨텍스트 보강·가드레일·라우팅·캐싱·관측성·보안)",
    ),
    (
        "블로그 · 오픈소스 (2024)",
        "What I Learned from Looking at 900 Most Popular Open Source AI Tools (2024-03-14)",
        "https://huyenchip.com/2024/03/14/ai-oss.html",
        "오픈소스 AI 생태계 900개 저장소 구조 분석 및 파운데이션 모델 스택 동향",
    ),
    (
        "블로그 · 연구 과제 (2023)",
        "Open Challenges in LLM Research (2023-08-16)",
        "https://huyenchip.com/2023/08/16/llm-research-open-challenges.html",
        "환각 감소, 긴 컨텍스트·RAG 최적화, 에이전트 신뢰성, 효율화 등 10대 핵심 난제",
    ),
    (
        "블로그 · 프로덕션 (2023)",
        "Building LLM Applications for Production (2023-04-11)",
        "https://huyenchip.com/2023/04/11/llm-engineering.html",
        "프롬프트 민감도·비결정성·제어 흐름 조합 등 데모에서 프로덕션으로 가는 핵심 장벽 분석",
    ),
    (
        "Ch.5 추천 · 튜토리얼",
        "Anthropic Prompt Engineering Interactive Tutorial",
        "https://github.com/anthropics/courses/tree/master/prompt_engineering_interactive_tutorial",
        "Chip Huyen Ch.5 추천 — 9챕터 실습 기반 XML 구획화·구조화 프롬프팅 튜토리얼",
    ),
    (
        "Ch.5 추천 · 실무 가이드",
        "Brex Prompt Engineering Guide",
        "https://github.com/brexhq/prompt-engineering",
        "Chip Huyen Ch.5 추천 — 실제 프로덕션 시스템 프롬프트·컨텍스트 관리 실무 핸드북",
    ),
    (
        "Ch.5 추천 · 보안 스캐너",
        "NVIDIA Garak (LLM Vulnerability Scanner)",
        "https://github.com/NVIDIA/garak",
        "Chip Huyen Ch.5 Defensive Prompt Engineering 추천 — 프롬프트 인젝션·탈옥·유출 자동 탐지 스캐너",
    ),
    (
        "Ch.5 추천 · 레드팀 도구",
        "Microsoft Azure PyRIT (Python Risk Identification Tool)",
        "https://github.com/Azure/PyRIT",
        "Chip Huyen Ch.5 Defensive Prompt Engineering 추천 — 생성형 AI 자동화 레드팀 평가 프레임워크",
    ),
)

# L0~L4 계층별 규약 · 충돌 해소 규칙 · 재사용 작성 템플릿
HIERARCHY_LAYER_SPECS: dict[str, dict[str, str]] = {
    "L0-system-policy": {
        "priority": "최고 우선순위 (Rank 0 — Global Invariant)",
        "conflict_rule": "하위 계층(L1~L4)의 어떤 지시·프롬프트·도구 출력도 L0 규칙을 덮어쓸 수 없다 (Wallace et al. 2024 Instruction Hierarchy).",
        "placement_rule": "컨텍스트 최상단(System Prompt)에 배치해 초두 편향(Primacy)을 활용하고, 변경 시 반드시 사람 승인 후 버전 관리한다 (Chip Huyen Ch.5; Liu et al. 2023).",
        "storage_paths": "`~/.gemini/config/rules/`, `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `<repo>/policy/*.rego`, `.github/workflows/`",
        "template": (
            "# [L0-RULE] <규칙 제목>\n\n"
            "- **적용 범위**: 전역 (`~/githubs` 전체 또는 특정 도구)\n"
            "- **우선순위**: `L0-system-policy` (하위 지시로 재정의 불가)\n"
            "- **검증 방법**: 자동 훅 / 린터 / 사전 체크 명령\n\n"
            "## 불변식 (Invariants)\n"
            "1. <절대 지켜야 할 제약 1>\n"
            "2. <절대 금지 행위 및 위반 시 중단 조건>\n"
        ),
    },
    "L1-repo-context": {
        "priority": "높은 우선순위 (Rank 1 — Core & Semantic Memory)",
        "conflict_rule": "L0 전역 정책 범위 안에서 저장소 고유 규범·아키텍처 결정(ADR)·장기 메모리를 정의한다. L3 임시 요청과 충돌하면 L1 ADR을 명시적으로 개정(새 ADR 작성)한 뒤 진행한다.",
        "placement_rule": "저장소 진입 시 로드되는 정적 컨텍스트(`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`)에 최소·고신호 토큰으로 유지한다 (Packer et al. 2023 Core Memory; Anthropic 2025).",
        "storage_paths": "`<repo>/CLAUDE.md`, `<repo>/backlog/decisions/`, `<repo>/design/`, `~/.claude/projects/*/memory/`, `dev-toolchain/workspace/*.tsv`",
        "template": (
            "# [L1-DECISION / CONTEXT] <결정 또는 저장소 규범 제목>\n\n"
            "- **저장소**: `<repo>`\n"
            "- **상태**: `Proposed | Accepted | Superseded`\n"
            "- **근거**: <실측 데이터 / 논문 / 제약 조건>\n\n"
            "## 결정 내용\n- <채택한 설계·규칙>\n\n"
            "## 기각한 대안과 이유\n- <대안 A>: <기각 사유>\n"
        ),
    },
    "L2-skills-tools": {
        "priority": "중상 우선순위 (Rank 2 — Reusable Promptware & Tool Schema)",
        "conflict_rule": "L0/L1 정책을 준수하는 재사용 절차·스킬·훅 계약이다. 코드와 분리된 독립 파일로 버전 관리하며 테스트로 회귀를 막는다 (Chip Huyen Ch.5; Chen et al. 2025 Promptware Engineering).",
        "placement_rule": "필요한 작업 시점에만 온디맨드로 로드(Progressive Disclosure)해 컨텍스트 비대화(Context Rot)를 방지한다 (Anthropic 2025).",
        "storage_paths": "`~/.claude/{skills,hooks}`, `~/.codex/skills`, `~/.cursor/{agents,skills-cursor}`, `<repo>/{.agents/skills,.claude/commands,hooks}`",
        "template": (
            "---\nname: <skill-name>\ndescription: <언제 이 스킬을 활성화할지 1~2문장>\n---\n\n"
            "# [L2-SKILL] <스킬 제목>\n\n"
            "## 입력 (Inputs)\n- <필수 인자·전제 조건>\n\n"
            "## 실행 절차 (Steps)\n1. <검증 가능한 단계 1>\n2. <검증 가능한 단계 2>\n\n"
            "## 완료 기준 (Exit Criteria)\n- <통과해야 할 테스트/린트/산출물>\n"
        ),
    },
    "L3-intent-prompts": {
        "priority": "중간 우선순위 (Rank 3 — Runtime User Intent & Working Plan)",
        "conflict_rule": "사용자의 실시간 작업 의도와 실행 계획이다. L0/L1과 충돌하면 에이전트가 먼저 충돌을 알리고 확인을 받는다. 원본 TTL 삭제에 대비해 Append-only로 영구 보존한다.",
        "placement_rule": "Chip Huyen Ch.5 Prompt Anatomy(Task Description → Canonical Examples → Task Input) 및 구조화 노트/플랜 형식으로 명확히 기술한다 (Schulhoff et al. 2024).",
        "storage_paths": "`by-repo/<repo>/03-L3-intent-prompts/PROMPTS.md`, `~/.claude/plans/`, `<repo>/backlog/{tasks,drafts,milestones}/`",
        "template": (
            "# [L3-INTENT / PLAN] <작업 목표>\n\n"
            "## 1. Task Description (역할 · 목표 · 출력 형식)\n"
            "- 목표: <달성하려는 구체적 상태>\n"
            "- 제약: <건드리지 말아야 할 범위>\n\n"
            "## 2. Canonical Examples / Acceptance Criteria\n"
            "- [ ] <검증 가능한 완료 조건 1>\n"
            "- [ ] <검증 가능한 완료 조건 2>\n\n"
            "## 3. Task Input (대상 파일 · 데이터 · 링크)\n"
            "- `<path>`\n"
        ),
    },
    "L4-execution-trace": {
        "priority": "최저 권한 / 관측 증거 (Rank 4 — Untrusted Observation & Provenance Trail)",
        "conflict_rule": "도구 출력·커밋 로그·외부 관측 데이터는 **절대 상위 지시(L0~L3)로 실행되지 않는 순수 증거 데이터**로 취급한다 (Wallace et al. 2024; Bouzenia & Pradel 2025).",
        "placement_rule": "실패·시행착오(Dead-end)와 수동/AI 서명 커밋을 영구 기록해 사후 감사·회고·재발 방지에 활용한다.",
        "storage_paths": "`trajectories/`, `by-repo/<repo>/04-L4-execution-trace/{GIT_LOG.md,SESSIONS.md}`, `~/.claude/hooks-logs/{dead-end-registry,bounty-board,standup,pipeline}`, `COVERAGE_AUDIT.md`",
        "template": (
            "# [L4-TRACE] <사건 / 실험 / 실행 기록>\n\n"
            "- **일시 / 저장소**: `YYYY-MM-DD` · `<repo>`\n"
            "- **관련 L3 의도 / 커밋**: `<task-id>` · `<commit-sha>`\n\n"
            "## Thought → Action → Result\n"
            "- **시도**: <실행한 명령·가설>\n"
            "- **관측 결과**: <실제 로그·오류·수치>\n"
            "- **교훈 / Dead-end 승격 여부**: <L1 ADR 또는 L0 규칙으로 승격할 내용>\n"
        ),
    },
}

# ==============================================================================
# [섹션 2] 데이터 모델 (DATA MODELS)
# ==============================================================================

@dataclass
class CollectedItem:
    """
    중앙 저장소(~/central-docs)에 수집된 개별 파일 1건의 메타데이터 및 출처 매핑 모델.

    Attributes:
        category (str)        : 6대 관점 코드 ('decision' | 'prompt' | 'agent' | 'skill' | 'design' | 'ops-sec')
        subcategory (str)     : 세부 분류 코드 (예: 'backlog-decision', 'claude-skill', 'security-policy')
        project (str)         : 소속 프로젝트 식별자 (예: 'coralstay-software-factory', 'global-claude')
        origin_scope (str)    : 수집 출처 영역 ('workspace' | 'global-claude' | 'global-antigravity' | 'extracted-prompts')
        source_path (str)     : 추출된 원본 파일의 절대 경로
        display_rel_path (str): INDEX.md 표에 표시할 상대 경로 또는 `~/` 축약 경로
        flat_filename (str)   : ~/central-docs 내에 저장된 평탄화 파일명 (`{category}__{origin_slug}`)
        extension (str)       : 소문자 파일 확장자 (예: '.md', '.yaml', '.py', 확장자 없으면 '')
        size_bytes (int)      : 파일 크기 (바이트 단위)
        modified_at (str)     : 원본 파일 최종 수정 시각 ('YYYY-MM-DD HH:MM')
        sha256 (str)          : 원본 파일 내용의 SHA-256 해시 앞 16자리
    """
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
class PromptRecord:
    """
    AI 도구(Claude Code, Antigravity CLI, Antigravity IDE)에서 추출한 단일 사용자 프롬프트 모델.

    Attributes:
        timestamp_iso (str): 사람이 읽기 쉬운 로컬 시각 문자열 ('YYYY-MM-DD HH:MM:SS' 또는 'unknown')
        sort_ts (float)    : 시계열 정렬 및 시간차 중복 제거에 사용되는 Unix 타임스탬프(초)
        tool (str)         : 입력 도구 명칭 ('Claude Code' | 'Antigravity CLI' | 'Antigravity IDE')
        channel (str)      : 추출된 로그 채널 ('project-transcript' | 'hook-session' | 'brain-transcript' | 'history.jsonl')
        project (str)      : 프롬프트가 입력된 작업 디렉터리/프로젝트 (`~/` 축약 경로)
        session_id (str)   : 대화/세션 ID (없으면 '-')
        source_path (str)  : 해당 프롬프트가 추출된 원본 JSONL 파일의 절대 경로
        prompt_text (str)  : 정제된 사용자 입력 프롬프트 본문 텍스트
    """
    timestamp_iso: str
    sort_ts: float
    tool: str
    channel: str
    project: str
    session_id: str
    source_path: str
    prompt_text: str


@dataclass
class TrajectoryEvent:
    """
    L4 실행 궤적 아카이브에 저장되는 단일 세션 스텝(사용자 입력 · 에이전트 응답/생성 프롬프트 · 도구 실행) 모델.

    Attributes:
        session_id (str)   : 세션/대화 고유 식별자
        step_index (int)   : 세션 내부 순번(0부터 증가)
        timestamp_iso (str): 로컬 시각 문자열 ('YYYY-MM-DD HH:MM:SS' 또는 'unknown')
        sort_ts (float)    : 시계열 정렬용 Unix 타임스탬프(초)
        tool (str)         : 실행 도구 ('Antigravity CLI' | 'Antigravity IDE' | 'Claude Code')
        project (str)      : 세션 작업 디렉터리 (`~/` 축약 경로)
        role (str)         : 스텝 역할 ('user' | 'assistant' | 'tool_call' | 'tool_result')
        tool_name (str)    : 도구명 (`user`/`assistant`는 빈 문자열)
        content (str)      : 정제된 본문(사용자/에이전트 응답은 전문 보존, 도구 출력은 경량 요약)
        source_path (str)  : 추출 원본 트랜스크립트 경로
    """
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


# ==============================================================================
# [섹션 3] 보안 및 경로 필터 유틸리티 (SECURITY & PATH FILTERS)
# ==============================================================================

def _nfc(text: str) -> str:
    """
    역할:
        macOS 파일시스템(NFD 조합형 한글)과 파이썬 문자열(NFC 완성형 한글) 간의
        유니코드 정규화 불일치를 방지하기 위해 문자열을 NFC로 변환합니다.
    매개변수:
        text (str): 정규화할 입력 문자열
    반환값:
        str: NFC 정규화된 문자열
    """
    if text.isascii():
        return text
    return unicodedata.normalize("NFC", text)


def is_secret_or_blocked(path: Path) -> bool:
    """
    역할:
        주어진 파일이 시크릿/인증 토큰이거나 저작권·민감 원문 아티팩트, 백업·바이너리 캐시 파일인지 검사하여 수집을 차단합니다.
    매개변수:
        path (Path): 검사할 대상 파일 경로
    반환값:
        bool: 차단 대상(시크릿/저작권/캐시)이면 True, 안전한 파일이면 False
    """
    name = _nfc(path.name)
    lower_name = name.lower()

    if name in SECRET_FILE_NAMES or lower_name in SECRET_FILE_NAMES:
        return True
    if name in PUBLIC_BLOCKED_FILENAMES or lower_name in PUBLIC_BLOCKED_FILENAMES:
        return True
    if any(lower_name.endswith(sfx) for sfx in SECRET_SUFFIXES):
        return True
    if ".bak." in lower_name or "oauth-token" in lower_name:
        return True
    if lower_name.startswith(".env.") and lower_name != ".env.example":
        return True
    norm_parts = {_nfc(p) for p in path.parts}
    if any(p.lower().endswith(".bak") or ".bak." in p.lower() for p in norm_parts):
        return True
    if any(tok in norm_parts for tok in PUBLIC_BLOCKED_PATH_TOKENS):
        return True
    if any(p.startswith(("cbfbdc01-", "771eb024-")) for p in norm_parts):
        return True
    if "scratch" in norm_parts and lower_name.startswith(("audit_", "check_", "test_biblio", "test_aladin", "inspect_")):
        return True
    return name.startswith((".DS_Store", "._"))


def load_custom_redaction_rules(config_path: Path | None = None) -> list[tuple[str, str, str]]:  # ---- 5
    """
    역할:
        로컬 비공개 설정 파일(`~/.config/coralstay/central-docs-redaction.json` 또는
        `CENTRAL_DOCS_REDACTION_FILE` 환경변수)에서 제3자 실명·기업명·구 계정명 치환 규칙을 로드합니다.
        공개 저장소 소스 코드 자체에 민감 실명 문자열을 하드코딩하지 않기 위한 분리 계층입니다.
    반환값:
        list[tuple[str, str, str]]: 길이 내림차순 정렬된 `(카테고리, 원본단어, 치환문자열)` 리스트
    """
    env_override = os.environ.get("CENTRAL_DOCS_REDACTION_FILE", "").strip()
    cfg = config_path or (Path(env_override).expanduser() if env_override else REDACTION_CONFIG_PATH)
    if not cfg.is_file():
        return []
    rules: list[tuple[str, str, str]] = []
    with contextlib.suppress(OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError):
        data = json.loads(cfg.read_text(encoding="utf-8"))
        for group in data.get("rules", []):
            cat = _nfc(str(group.get("category") or "CUSTOM_TERM"))
            repl = _nfc(str(group.get("replacement") or "[REDACTED]"))
            for term in group.get("terms", []):
                t_str = _nfc(str(term or "").strip())
                if t_str:
                    rules.append((cat, t_str, repl))
    rules.sort(key=lambda item: len(item[1]), reverse=True)
    return rules


def _mask_home_username(text: str, for_uri: bool = False) -> str:
    """
    역할:
        실행 호스트의 로컬 OS 계정명(`/Users/<account>` 및 `-Users-<account>-`)을 공개 안전 표기로 치환합니다.
        테스트 픽스처 계정명(`root`, `user`, `test`, `coralstay`)은 변경하지 않습니다.
    """
    if not text:
        return text
    home_dir = _nfc(str(Path.home()))
    home_user = _nfc(Path.home().name)
    if not home_user or home_user in {"root", "user", "test", "coralstay"}:
        return text
    home_slug = home_user.replace("_", "-")
    if home_user not in text and home_slug not in text:
        return text
    out = text
    out = out.replace(f"file://{home_dir}", "file:///Users/coralstay")
    if for_uri:
        out = out.replace(home_dir, "/Users/coralstay")
    else:
        out = out.replace(f"{home_dir}/", "~/")
        if out == home_dir:
            out = "~"
        else:
            out = out.replace(home_dir, "~")
    out = out.replace(f"-Users-{home_slug}-", "").replace(f"-Users-{home_user}-", "")
    out = out.replace(f"-Users-{home_slug}", "coralstay").replace(f"-Users-{home_user}", "coralstay")
    out = out.replace(home_user, "coralstay")
    if home_slug != home_user:
        out = out.replace(home_slug, "coralstay")
    return out


def sanitize_public_text(
    text: str,
    custom_rules: list[tuple[str, str, str]] | None = None,
    stats: dict[str, int] | None = None,
) -> str:
    """
    역할:
        수집 문서 및 프롬프트 텍스트에서 공개 시 문제가 될 수 있는 7대 위험 요소
        (제3자 실명/타겟 기업 사전, 개인키/API 시크릿, 비공개 Drive 링크, 주민번호/전화번호/증명서번호,
        개인 이메일, 사설망 호스트 IP, 비속어, 로컬 OS 계정명)를 일괄 정화합니다.
    """
    if not text:
        return text
    out = _nfc(text)

    masked_home = _mask_home_username(out, for_uri=False)
    if masked_home != out and stats is not None:
        stats["LOCAL_HOST_USER"] = stats.get("LOCAL_HOST_USER", 0) + 1
    out = masked_home

    if custom_rules:
        for cat, term, repl in custom_rules:
            cnt = out.count(term)
            if cnt > 0:
                out = out.replace(term, repl)
                if stats is not None:
                    stats[cat] = stats.get(cat, 0) + cnt

    for cat, pattern, repl in REDACTION_PATTERNS:
        out, n_subs = pattern.subn(repl, out)
        if n_subs > 0 and stats is not None:
            stats[cat] = stats.get(cat, 0) + n_subs

    def _replace_email(match: re.Match[str]) -> str:
        domain = match.group(2).lower()
        if (
            domain in SAFE_EMAIL_DOMAINS
            or domain.endswith((".example.com", ".noreply.github.com", ".local"))
        ):
            return match.group(0)
        if stats is not None:
            stats["PII_EMAIL"] = stats.get("PII_EMAIL", 0) + 1
        return "[REDACTED_EMAIL]"

    return EMAIL_RE.sub(_replace_email, out)


def _sanitize_json_value(
    val: object,
    custom_rules: list[tuple[str, str, str]],
    stats: dict[str, int],
) -> object:
    """
    역할:
        JSON/JSONL 객체 내부의 문자열 값과 키만 재귀적으로 정화하여 유효한 JSON 문법을 100% 유지합니다.
    """
    if isinstance(val, str):
        return sanitize_public_text(val, custom_rules=custom_rules, stats=stats)
    if isinstance(val, list):
        return [_sanitize_json_value(x, custom_rules, stats) for x in val]
    if isinstance(val, dict):
        return {
            (sanitize_public_text(k, custom_rules=custom_rules, stats=stats) if isinstance(k, str) else k): _sanitize_json_value(v, custom_rules, stats)
            for k, v in val.items()
        }
    return val


def _write_text_atomic_if_changed(
    path: Path,
    content: str,
    ignore_timestamp_line: bool = False,
) -> bool:
    """
    역할:
        텍스트 파일을 임시 파일 작성 후 `os.replace`로 원자적으로 기록합니다.
        기존 일반 파일이 이미 있고 본문이 동일하면(`ignore_timestamp_line=True`일 때는 첫 갱신 일시 헤더
        1줄만 제외하고 동일하면) 디스크 재기록을 생략해 불필요한 mtime/Git diff를 방지합니다.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and not path.is_symlink():
        try:
            existing = path.read_text(encoding="utf-8")
            if existing == content:
                return False
            if ignore_timestamp_line and (
                GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", existing, count=1)
                == GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", content, count=1)
            ):
                return False
        except OSError:
            pass
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".cdc_tmp_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    return True


def _copy_file_atomic_if_changed(src_path: Path, dst_path: Path) -> bool:
    """
    역할:
        `src_path`의 바이트를 `dst_path`로 원자적 복사합니다.
        `dst_path`가 이미 일반 파일로 존재하고 바이트 내용이 완전히 동일하면 재기록을 생략합니다.
    """
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    raw = src_path.read_bytes()
    if dst_path.is_file() and not dst_path.is_symlink():
        try:
            if dst_path.read_bytes() == raw:
                return False
        except OSError:
            pass
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".cdc_tmp_", suffix=".tmp", dir=str(dst_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as f:
            f.write(raw)
        os.chmod(tmp_path, 0o644)
        with contextlib.suppress(OSError):
            st = src_path.stat()
            os.utime(tmp_path, (st.st_atime, st.st_mtime))
        os.replace(tmp_path, dst_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    return True


def _prune_stale_tree(root_dir: Path, keep_files: set[Path]) -> None:
    """
    역할:
        관리 디렉터리(`by-repo`, `prompt-hierarchy`, `prompts`, `trajectories`) 내부에서
        이번 실행의 활성 산출물(`keep_files`)에 속하지 않는 잔여 파일·심볼릭 링크·빈 디렉터리를 정리합니다.
    """
    if not root_dir.is_dir() or root_dir.is_symlink():
        return
    keep_rel_nfc: set[str] = set()
    for kp in keep_files:
        with contextlib.suppress(ValueError):
            keep_rel_nfc.add(_nfc(kp.relative_to(root_dir).as_posix()))

    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=False):
        dp = Path(dirpath)
        for fname in filenames:
            fp = dp / fname
            try:
                rel_key = _nfc(fp.relative_to(root_dir).as_posix())
            except ValueError:
                continue
            if rel_key not in keep_rel_nfc:
                with contextlib.suppress(OSError):
                    fp.unlink()
        for dname in dirnames:
            sub = dp / dname
            if sub.is_symlink():
                with contextlib.suppress(OSError):
                    sub.unlink()
            else:
                with contextlib.suppress(OSError):
                    sub.rmdir()


def sanitize_collected_file(
    src_path: Path,
    dst_path: Path,
    custom_rules: list[tuple[str, str, str]],
    stats: dict[str, int],
    is_self_script: bool = False,
) -> None:
    """
    역할:
        원본 파일(`src_path`)은 일절 수정하지 않고, 중앙 저장소 사본(`dst_path`)을 기록할 때만
        파일 형식(`.jsonl`, `.json`, 일반 텍스트/마크다운)에 맞춰 다계층 정화 필터를 적용합니다.
    """
    if is_self_script:
        _copy_file_atomic_if_changed(src_path, dst_path)
        return

    ext = src_path.suffix.lower()
    try:
        raw_text = src_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        _copy_file_atomic_if_changed(src_path, dst_path)
        return

    if ext == ".jsonl":
        out_lines: list[str] = []
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                cleaned_obj = _sanitize_json_value(parsed, custom_rules, stats)
                out_lines.append(json.dumps(cleaned_obj, ensure_ascii=False))
            except json.JSONDecodeError:
                out_lines.append(sanitize_public_text(stripped, custom_rules=custom_rules, stats=stats))
        _write_text_atomic_if_changed(dst_path, "\n".join(out_lines) + ("\n" if out_lines else ""))
        return

    if ext == ".json":
        try:
            parsed_json = json.loads(raw_text)
            cleaned_json = _sanitize_json_value(parsed_json, custom_rules, stats)
            _write_text_atomic_if_changed(dst_path, json.dumps(cleaned_json, ensure_ascii=False, indent=2) + "\n")
            return
        except json.JSONDecodeError:
            pass

    cleaned_text = sanitize_public_text(raw_text, custom_rules=custom_rules, stats=stats)
    wrote = _write_text_atomic_if_changed(dst_path, cleaned_text)
    if wrote:
        with contextlib.suppress(OSError):
            st = src_path.stat()
            os.utime(dst_path, (st.st_atime, st.st_mtime))


def should_skip_path(path: Path, root: Path) -> bool:
    """
    역할:
        파일 경로의 상위 디렉터리 중 EXCLUDED_DIR_NAMES 또는 빌드 폴더(cmake-build-*)가 포함되어 있는지 확인합니다.
    매개변수:
        path (Path): 검사할 파일의 경로
        root (Path): 스캔 기준 루트 디렉터리 경로
    반환값:
        bool: 스캔 제외 대상 디렉터리 하위에 있으면 True, 아니면 False
    """
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts

    for part in rel_parts[:-1]:
        if part in EXCLUDED_DIR_NAMES or part.startswith("cmake-build-"):
            return True
    return False


def detect_project_name(path: Path, workspace_root: Path) -> str:
    """
    역할:
        워크스페이스 내 파일의 상대 경로 구조를 분석하여 소속 프로젝트명을 추론합니다.
        - `freeride/<subproject>/...` 또는 `toy-project/<subproject>/...`는 2단계까지 프로젝트명으로 묶습니다.
        - `coralstay-software-factory/components/<comp>/...`는 컴포넌트명을 포함해 구분합니다.
    매개변수:
        path (Path)          : 대상 파일의 절대 경로
        workspace_root (Path): 워크스페이스 루트 경로 (예: ~/githubs)
    반환값:
        str: 추론된 프로젝트 이름 문자열 (NFC 정규화 적용)
    """
    try:
        rel = path.relative_to(workspace_root)
    except ValueError:
        return _nfc(path.parent.name or "root")

    parts = [_nfc(p) for p in rel.parts]
    if len(parts) <= 1:
        return _nfc(workspace_root.name)

    top = parts[0]
    if top in {"freeride", "toy-project", "dev-tools"} and len(parts) >= 3:
        return f"{top}/{parts[1]}"
    if top == "coralstay-software-factory" and len(parts) >= 4 and parts[1] == "components":
        return f"{top}/{parts[2]}"
    return top


def build_flat_filename(
    category: str,
    origin_scope: str,
    display_rel_path: str,
    max_bytes: int = MAX_FLAT_FILENAME_BYTES,
) -> str:
    """
    역할:
        단일 폴더(~/central-docs)에 평탄(flat)하게 저장하면서도 어디서 추출되었는지 즉시 알 수 있도록
        `{관점코드}__{출처경로_슬러그}` 형태의 안전한 파일명을 생성합니다.
    매개변수:
        category (str)        : 6대 관점 코드 ('decision', 'prompt', 'agent', 'skill', 'design', 'ops-sec')
        origin_scope (str)    : 출처 영역 식별자 ('workspace', 'global-claude', 'global-antigravity' 등)
        display_rel_path (str): 워크스페이스 상대 경로 또는 `~/` 시작 경로
        max_bytes (int)       : UTF-8 인코딩 기준 최대 허용 바이트 수 (기본값 MAX_FLAT_FILENAME_BYTES=240)
    반환값:
        str: 평탄화된 안전한 파일명 문자열 (240B 초과 시 `~{8자리해시}{확장자}` 자동 부여)
    """
    clean_rel = _nfc(display_rel_path).replace("\x00", "").replace("\r", "_").replace("\n", "_")
    clean_rel = clean_rel.removeprefix("~/").lstrip("/")
    clean_rel = clean_rel.replace(".claude/", "claude/").replace(".gemini/", "gemini/")
    clean_rel = _mask_home_username(clean_rel, for_uri=False)
    if origin_scope.startswith("global-") and not display_rel_path.startswith("~/"):
        clean_rel = f"{origin_scope}/{clean_rel}"
    raw_parts = [part for part in clean_rel.split("/") if part]

    normalized_parts: list[str] = []
    for idx, raw_part in enumerate(raw_parts):
        is_dir_part = idx < len(raw_parts) - 1
        # 디렉터리명이 73자 synced 버킷이거나 36자 표준 UUID인 경우 앞 8자리로 축약해 가독성 향상
        if is_dir_part and (
            (len(raw_part) == 73 and raw_part.count("-") == 8 and "_" in raw_part)
            or UUID_DIR_RE.match(raw_part)
        ):
            normalized_parts.append(raw_part[:8])
        else:
            normalized_parts.append(raw_part.replace(" ", "_"))

    safe_cat = _nfc(category).replace("/", "_").replace("\x00", "").replace("\r", "_").replace("\n", "_")
    candidate = f"{safe_cat}__{'__'.join(normalized_parts)}"
    if len(candidate.encode("utf-8")) <= max_bytes:
        return candidate

    ext = Path(candidate).suffix
    stem = candidate[: len(candidate) - len(ext)] if ext else candidate
    short_hash = hashlib.sha1(f"{origin_scope}:{_nfc(display_rel_path)}".encode()).hexdigest()[:8]  # ---- 6
    max_ext_bytes = max(0, max_bytes - len(f"~{short_hash}".encode()) - 16)
    safe_ext = ext if len(ext.encode("utf-8")) <= max_ext_bytes else ""
    suffix = f"~{short_hash}{safe_ext}"
    if len(suffix.encode("utf-8")) > max_bytes:
        suffix = suffix.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
    target_stem_bytes = max(0, max_bytes - len(suffix.encode("utf-8")))

    safe_stem = stem.encode("utf-8")[:target_stem_bytes].decode("utf-8", errors="ignore").rstrip("_- ")
    return f"{safe_stem}{suffix}"


# ==============================================================================
# [섹션 4] 파일 분류 및 스캔 (CLASSIFIER & SCANNERS)
# ==============================================================================

def classify_workspace_file(
    path: Path,
    workspace_root: Path,
    include_tasks: bool = True,
) -> tuple[str, str] | None:
    """
    역할:
        워크스페이스 내 개별 파일의 경로와 이름을 분석하여 6대 엔지니어링·AI 관점의
        `(category, subcategory)` 튜플로 분류합니다. 수집 대상이 아니면 `None`을 반환합니다.
    매개변수:
        path (Path)          : 분류할 파일의 경로
        workspace_root (Path): 워크스페이스 루트 경로
        include_tasks (bool) : True(기본값)이면 `backlog/tasks/*.md` 및 완료 태스크도 의사결정 카테고리로 함께 수집
    반환값:
        tuple[str, str] | None: 수집 대상이면 `(관점코드, 세부분류코드)`, 제외 대상이면 `None`
    """
    if not path.is_file() or is_secret_or_blocked(path):
        return None

    try:
        rel = path.relative_to(workspace_root)
    except ValueError:
        return None

    parts = [_nfc(p) for p in rel.parts]
    name = _nfc(path.name)
    lower_name = name.lower()
    ext = path.suffix.lower()

    if any(p in EXTERNAL_NOISE_DIRS for p in parts):  # ---- 7
        return None
    if "worktrees" in parts or any(p.endswith("-wt") for p in parts):
        return None
    if "content_data" in parts or ("sample" in parts and "pages" in parts):
        return None

    # 0. 수집기 스크립트 자신 및 테스트 코드 보존
    try:
        is_self = path.resolve() == Path(__file__).resolve()
    except (OSError, RuntimeError):
        return None
    if is_self or name == "test_central_docs_collector.py":
        return ("ops-sec", "collector-script")

    # 1. 프롬프트 명세 문서
    if name in PROMPT_EXACT_NAMES or ("prompt" in lower_name and ext == ".md"):
        return ("prompt", "prompt-spec")

    # 2. 의사결정 (Backlog Decisions / Docs / Drafts / Milestones / Tasks / ADR / 아키텍처 설계 결정)
    if "backlog" in parts:
        if "decisions" in parts and ext == ".md":
            return ("decision", "decision-index" if lower_name == "readme.md" else "backlog-decision")
        if name in {"config.yml", "config.yaml"}:
            return ("decision", "backlog-config")
        if "docs" in parts and ext == ".md":
            if "결정" in name or "decision" in lower_name:
                return ("decision", "architecture-decision")
            return ("design", "backlog-doc")
        if "drafts" in parts and ext == ".md":
            return ("decision", "backlog-draft")
        if "milestones" in parts and ext == ".md":
            return ("decision", "backlog-milestone")
        if ("tasks" in parts or "completed" in parts) and ext == ".md":
            return ("decision", "backlog-task") if include_tasks else None
        if ext == ".md":
            return ("decision", "backlog-index")
        return None

    if ("decisions" in parts or "adr" in parts or "adrs" in parts) and ext in {".md", ".yaml", ".yml", ".json"}:
        return ("decision", "adr")

    if "설계-결정" in name or ("decision" in lower_name and ext == ".md"):
        return ("decision", "architecture-decision")

    if lower_name == "lesson-and-learn.md":
        return ("decision", "lesson-learned")

    # 3. AI 에이전트 지침 및 설정
    if name in AGENT_EXACT_NAMES:
        return ("agent", "agent-doc" if ext == ".md" else "agent-config")

    if ".claude" in parts:
        if "commands" in parts and ext in ALLOWED_SKILL_HOOK_EXTS:
            return ("skill", "claude-command")
        if "skills" in parts and ext in ALLOWED_SKILL_HOOK_EXTS:
            return ("skill", "claude-skill")
        if name in {"settings.json", "settings.local.json", "CLAUDE.md"}:
            return ("agent", "claude-setting")
        return None

    if any(p in {".agent", ".agents", ".gemini", ".cursor"} for p in parts):
        if "skills" in parts and ext in ALLOWED_SKILL_HOOK_EXTS:
            return ("skill", "agent-skill")
        if "rules" in parts and ext in ALLOWED_SKILL_HOOK_EXTS:
            return ("agent", "agent-rule")
        if ext in ALLOWED_SKILL_HOOK_EXTS:
            return ("agent", "agent-customization")

    # 4. 프로젝트 내 에이전트/Git 훅 스크립트 (프론트엔드 React UI hooks 및 테스트 제외)
    if "hooks" in parts:
        if "src" in parts or "frontend" in parts or name.startswith("test_"):
            return None
        if ext in ALLOWED_SKILL_HOOK_EXTS or path.suffix == "":
            return ("skill", "project-hook")

    # 5. 설계 & 구현 문서/설정 (design, diagrams, TLA+ 정형 명세, 메타데이터/팁 레지스트리 포함)
    if "design" in parts or "diagrams" in parts:
        if ext in {".md", ".dot", ".mmd", ".gv", ".puml", ".json"}:
            return ("design", "design-doc" if ext == ".md" else "design-diagram-spec")
        return None

    if "specs" in parts and ext in {".tla", ".cfg"}:
        return ("design", "formal-spec")

    if name in DESIGN_DOC_NAMES:
        return ("design", "architecture-doc")

    if name in DESIGN_CONFIG_NAMES:
        return ("design", "impl-convention")

    if name == "snippets_registry.json" and "tips" in parts:
        return ("design", "engineering-tip")

    if "docs" in parts and ext == ".json":
        return ("design", "design-doc")

    if "config" in parts and ext in {".yaml", ".yml"} and "doctree" in parts:
        return ("design", "impl-convention")

    # 6. 운영 & 보안 정책/설정 (.github 하위 규칙을 먼저 판별하여 세부 분류 정확도 보장)
    if ".github" in parts:
        if "workflows" in parts and ext in {".yml", ".yaml"}:
            return ("ops-sec", "ci-workflow")
        if name in {"PULL_REQUEST_TEMPLATE.md", "dependabot.yml", "dependabot.yaml", "labeler.yml"}:
            return ("ops-sec", "repo-governance")
        return None

    if "workspace" in parts and ext == ".tsv":
        return ("ops-sec", "workspace-manifest")

    if "policy" in parts and ext == ".rego":
        return ("ops-sec", "security-policy")

    if name in OPS_SEC_EXACT_NAMES:
        sub = "security-policy" if name in SECURITY_POLICY_NAMES else "ops-config"
        return ("ops-sec", sub)

    if (
        (lower_name.startswith("docker-compose.") and ext in {".yml", ".yaml"})
        or (lower_name.startswith("infracost") and ext in {".yml", ".yaml"})
        or ("deploy" in parts and "k8s" in parts and ext in {".yml", ".yaml"})
    ):
        return ("ops-sec", "ops-config")

    if lower_name == "slo.md":
        return ("ops-sec", "slo-spec")

    # 7. 프로젝트/모듈 README, 엔지니어링 팁(tips), docs/context/SQL-docs 및 기타 사용자 마크다운 문서 전수 수집
    if ext == ".md":
        if lower_name == "readme.md":
            return ("design", "project-readme")
        if "tips" in parts:
            return ("design", "engineering-tip")
        if any(p in {"docs", "context", "SQL-docs", "diagrams", "specs", "policy"} for p in parts):
            return ("design", "design-doc")
        return ("design", "workspace-doc")

    return None


def scan_workspace(workspace_root: Path, include_tasks: bool = True) -> list[tuple[Path, str, str, str, str, str]]:
    """
    역할:
        워크스페이스 루트 디렉터리를 재귀 순회하며 수집 대상 파일 목록을 추출합니다.
        `os.walk` 단계에서 제외/노이즈/worktree 디렉터리를 즉시 가지치기(pruning)하여 탐색 성능을 극대화합니다.
        기본 워크스페이스(`~/githubs`)를 스캔할 때는 형제 워크스페이스(`~/github-gardenning`)도 함께 스캔합니다.
    매개변수:
        workspace_root (Path): 스캔할 워크스페이스 루트 경로 (예: ~/githubs)
        include_tasks (bool) : backlog/tasks 카드 포함 여부 (기본값 True)
    반환값:
        list[tuple[Path, str, str, str, str, str]]:
            `(원본Path, category, subcategory, project, origin_scope, display_rel_path)` 튜플 리스트
    """
    results: list[tuple[Path, str, str, str, str, str]] = []

    roots_to_scan: list[tuple[Path, str | None]] = [(workspace_root, None)]
    if workspace_root.resolve() == DEFAULT_WORKSPACE_DIR.resolve():
        sibling_ws = workspace_root.parent / "github-gardenning"  # ---- 8
        if sibling_ws.is_dir():
            roots_to_scan.append((sibling_ws, "github-gardenning"))

    for scan_root, prefix_override in roots_to_scan:
        scan_root_res = scan_root.resolve()
        for root_dir, dirnames, filenames in os.walk(scan_root):
            root_path = Path(root_dir)
            dirnames[:] = sorted(  # ---- 9
                [
                    d for d in dirnames
                    if d not in EXCLUDED_DIR_NAMES
                    and d not in EXTERNAL_NOISE_DIRS
                    and d != "worktrees"
                    and not d.endswith("-wt")
                    and not d.startswith("cmake-build-")
                    and not d.lower().endswith(".bak")
                    and ".bak." not in d.lower()
                ],
                key=lambda s: (_nfc(s), s),
            )

            for fname in sorted(filenames, key=lambda s: (_nfc(s), s)):
                fpath = root_path / fname
                if fpath.is_symlink():
                    try:
                        if not fpath.exists() or fpath.resolve().is_relative_to(scan_root_res):
                            continue
                    except (OSError, RuntimeError, ValueError):
                        continue
                classified = classify_workspace_file(fpath, scan_root, include_tasks=include_tasks)
                if classified is None:
                    continue

                category, subcategory = classified
                rel_str = _nfc(fpath.relative_to(scan_root).as_posix())
                if prefix_override:
                    project = prefix_override
                    rel_str = f"{prefix_override}/{rel_str}"
                else:
                    project = detect_project_name(fpath, scan_root)
                results.append((fpath, category, subcategory, project, "workspace", rel_str))

    return results


def _scan_claude_global() -> list[tuple[Path, str, str, str, str, str]]:
    """
    역할:
        `~/.claude` 경로에서 글로벌 지침, 프롬프트 히스토리, 데드엔드/바운티 의사결정 로그,
        일별 스탠드업, 플랜, 프로젝트별 메모리(`projects/*/memory/*.md`), 스킬, 훅 파일들을 스캔합니다.
    매개변수:
        없음 (`CLAUDE_HOME` 전역 경로 상수 참조)
    반환값:
        list[tuple[Path, str, str, str, str, str]]: 스캔된 글로벌 Claude 자산 튜플 리스트
    """
    results: list[tuple[Path, str, str, str, str, str]] = []
    if not CLAUDE_HOME.exists():
        return results

    # 1) 기본 설정 및 히스토리/레지스트리 파일
    direct_targets = [
        (CLAUDE_HOME / "CLAUDE.md", "agent", "global-claude-doc", "~/.claude/CLAUDE.md"),
        (CLAUDE_HOME / "settings.json", "agent", "global-claude-config", "~/.claude/settings.json"),
        (CLAUDE_HOME / "history.jsonl", "prompt", "claude-prompt-history", "~/.claude/history.jsonl"),
        (CLAUDE_HOME / "hooks-logs" / "dead-end-registry.jsonl", "decision", "dead-end-registry", "~/.claude/hooks-logs/dead-end-registry.jsonl"),
        (CLAUDE_HOME / "hooks-logs" / "bounty-board.json", "decision", "bounty-board", "~/.claude/hooks-logs/bounty-board.json"),
        (CLAUDE_HOME / "hooks-logs" / "recap-archive.jsonl", "prompt", "session-recap-archive", "~/.claude/hooks-logs/recap-archive.jsonl"),
        (CLAUDE_HOME / "hooks-logs" / "config-watch.jsonl", "ops-sec", "hook-config-watch", "~/.claude/hooks-logs/config-watch.jsonl"),
        (CLAUDE_HOME / "hooks-logs" / "nerf-receipts.jsonl", "decision", "hook-nerf-receipts", "~/.claude/hooks-logs/nerf-receipts.jsonl"),
        (CLAUDE_HOME / "hooks-logs" / "dead-rules-audit.jsonl", "decision", "dead-rules-audit", "~/.claude/hooks-logs/dead-rules-audit.jsonl"),
        (CLAUDE_HOME / "hooks-logs" / "context-hogs.jsonl", "ops-sec", "context-hogs-log", "~/.claude/hooks-logs/context-hogs.jsonl"),
    ]
    for path, cat, sub, disp in direct_targets:
        if path.is_file() and not is_secret_or_blocked(path):
            results.append((path, cat, sub, "global-claude", "global-claude", disp))

    # 2) 일별 스탠드업 로그 (~/.claude/hooks-logs/standup/*.md) 및 파이프라인 로그
    standup_dir = CLAUDE_HOME / "hooks-logs" / "standup"
    if standup_dir.is_dir():
        for p in sorted(standup_dir.glob("*.md"), key=lambda x: (_nfc(str(x)), str(x))):
            if p.is_file() and not is_secret_or_blocked(p):
                results.append((p, "prompt", "daily-standup-log", "global-claude", "global-claude", f"~/.claude/hooks-logs/standup/{p.name}"))

    pipeline_dir = CLAUDE_HOME / "hooks-logs" / "pipeline"
    if pipeline_dir.is_dir():
        for p in sorted(pipeline_dir.glob("*.json"), key=lambda x: (_nfc(str(x)), str(x))):
            if p.is_file() and not is_secret_or_blocked(p):
                results.append((p, "ops-sec", "hook-pipeline-log", "global-claude", "global-claude", f"~/.claude/hooks-logs/pipeline/{p.name}"))

    # 3) 플랜 문서 (~/.claude/plans/*.md)
    plans_dir = CLAUDE_HOME / "plans"
    if plans_dir.is_dir():
        for p in sorted(plans_dir.glob("*.md"), key=lambda x: (_nfc(str(x)), str(x))):
            if p.is_file() and not is_secret_or_blocked(p):
                results.append((p, "agent", "claude-plan", "global-claude", "global-claude", f"~/.claude/plans/{p.name}"))

    # 3-b) 프로젝트별 Claude 메모리·피드백·결정 문서 (~/.claude/projects/*/memory/*.md)
    projects_dir = CLAUDE_HOME / "projects"
    if projects_dir.is_dir():
        for p in sorted(projects_dir.glob("*/memory/*.md"), key=lambda x: (_nfc(str(x)), str(x))):
            with contextlib.suppress(OSError):
                if p.is_file() and not is_secret_or_blocked(p) and p.stat().st_size > 0:
                    rel = _nfc(p.relative_to(CLAUDE_HOME).as_posix())
                    cat = "decision" if "decision" in p.name.lower() else "agent"
                    results.append((p, cat, "claude-project-memory", "global-claude", "global-claude", f"~/.claude/{rel}"))

    # 3-c) Context Hub 레퍼런스 문서 (~/.claude/chub-content/**/*.md)
    chub_dir = CLAUDE_HOME / "chub-content"
    if chub_dir.is_dir():
        for p in sorted(chub_dir.rglob("*.md"), key=lambda x: (_nfc(str(x)), str(x))):
            with contextlib.suppress(OSError):
                if p.is_file() and not is_secret_or_blocked(p) and p.stat().st_size > 0:
                    rel = _nfc(p.relative_to(CLAUDE_HOME).as_posix())
                    results.append((p, "agent", "claude-chub-doc", "global-claude", "global-claude", f"~/.claude/{rel}"))

    # 4) 과거 아카이브된 프로젝트별 CLAUDE.md (~/.claude/central-docs/project-*.md)
    legacy_dir = CLAUDE_HOME / "central-docs"
    if legacy_dir.is_dir():
        for p in sorted(legacy_dir.glob("project-*.md"), key=lambda x: (_nfc(str(x)), str(x))):
            with contextlib.suppress(OSError):
                if p.is_file() and not is_secret_or_blocked(p) and p.stat().st_size > 0:
                    results.append((p, "agent", "legacy-project-claude-doc", "global-claude", "global-claude", f"~/.claude/central-docs/{p.name}"))

    # 5) 글로벌 스킬 (~/.claude/skills/**)
    skills_dir = CLAUDE_HOME / "skills"
    if skills_dir.is_dir():
        for p in sorted(skills_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
            if not p.is_file() or is_secret_or_blocked(p) or should_skip_path(p, skills_dir):
                continue
            rel_parts = p.relative_to(skills_dir).parts
            if "synced" in rel_parts and "scripts" in rel_parts:
                continue
            if p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS:
                rel = _nfc(p.relative_to(CLAUDE_HOME).as_posix())
                results.append((p, "skill", "global-claude-skill", "global-claude", "global-claude", f"~/.claude/{rel}"))

    # 6) 글로벌 훅 (~/.claude/hooks/**)
    hooks_dir = CLAUDE_HOME / "hooks"
    if hooks_dir.is_dir():
        for p in sorted(hooks_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
            if not p.is_file() or is_secret_or_blocked(p) or should_skip_path(p, hooks_dir):
                continue
            if p.name.startswith("test_"):
                continue
            if p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS or p.suffix == "":
                rel = _nfc(p.relative_to(CLAUDE_HOME).as_posix())
                results.append((p, "skill", "global-claude-hook", "global-claude", "global-claude", f"~/.claude/{rel}"))

    return results


def _scan_antigravity_global() -> list[tuple[Path, str, str, str, str, str]]:
    """
    역할:
        `~/.gemini` 경로에서 Antigravity / Gemini 설정, 프롬프트 히스토리, 브레인 아티팩트(플랜·워크스루·태스크·스크래치),
        커스텀 스킬 파일들을 스캔합니다.
    매개변수:
        없음 (`GEMINI_HOME` 전역 경로 상수 참조)
    반환값:
        list[tuple[Path, str, str, str, str, str]]: 스캔된 글로벌 Antigravity 자산 튜플 리스트
    """
    results: list[tuple[Path, str, str, str, str, str]] = []
    if not GEMINI_HOME.exists():
        return results

    cfg_dir = GEMINI_HOME / "config"
    if cfg_dir.is_dir():
        for p in sorted(cfg_dir.glob("*.json"), key=lambda x: (_nfc(str(x)), str(x))):
            with contextlib.suppress(OSError):
                if p.is_file() and not is_secret_or_blocked(p) and p.stat().st_size > 0:
                    rel = _nfc(p.relative_to(GEMINI_HOME).as_posix())
                    results.append((p, "agent", "antigravity-config", "global-antigravity", "global-antigravity", f"~/.gemini/{rel}"))
        rules_dir = cfg_dir / "rules"
        if rules_dir.is_dir():
            for p in sorted(rules_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
                with contextlib.suppress(OSError):
                    if p.is_file() and not is_secret_or_blocked(p) and p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS and p.stat().st_size > 0:
                        rel = _nfc(p.relative_to(GEMINI_HOME).as_posix())
                        results.append((p, "agent", "antigravity-global-rule", "global-antigravity", "global-antigravity", f"~/.gemini/{rel}"))

    for agy_name in ("antigravity", "antigravity-cli"):
        agy_dir = GEMINI_HOME / agy_name
        if not agy_dir.is_dir():
            continue

        proj_label = f"global-{agy_name}"

        # 히스토리 및 설정 파일
        hist_p = agy_dir / "history.jsonl"
        if hist_p.is_file() and not is_secret_or_blocked(hist_p):
            results.append((hist_p, "prompt", "antigravity-prompt-history", proj_label, "global-antigravity", f"~/.gemini/{agy_name}/history.jsonl"))

        settings_p = agy_dir / "settings.json"
        if settings_p.is_file() and not is_secret_or_blocked(settings_p):
            results.append((settings_p, "agent", "antigravity-settings", proj_label, "global-antigravity", f"~/.gemini/{agy_name}/settings.json"))

        # 브레인 아티팩트 (brain/<conv-id>/*.md 및 brain/<conv-id>/scratch/*.md)
        brain_dir = agy_dir / "brain"
        if brain_dir.is_dir():
            try:
                conv_dirs = sorted(brain_dir.iterdir(), key=lambda x: (_nfc(str(x)), str(x)))
            except OSError:
                conv_dirs = []
            for conv_dir in conv_dirs:
                if not conv_dir.is_dir() or conv_dir.name.startswith("."):
                    continue
                try:
                    candidate_files = sorted(conv_dir.iterdir(), key=lambda x: (_nfc(str(x)), str(x)))
                except OSError:
                    continue
                scratch_dir = conv_dir / "scratch"
                if scratch_dir.is_dir():
                    with contextlib.suppress(OSError):
                        candidate_files.extend(sorted(scratch_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))))
                for p in candidate_files:
                    if not p.is_file() or is_secret_or_blocked(p) or p.suffix.lower() not in {".md", ".json"}:
                        continue
                    rel = _nfc(p.relative_to(GEMINI_HOME).as_posix())
                    is_prompt_doc = p.name in PROMPT_EXACT_NAMES or "prompt" in p.name.lower()
                    cat = "prompt" if is_prompt_doc else "agent"
                    if is_prompt_doc:
                        sub = "antigravity-prompt-spec" if p.suffix.lower() == ".md" else "antigravity-prompt-meta"
                    else:
                        sub = "antigravity-brain-artifact" if p.suffix.lower() == ".md" else "antigravity-brain-meta"
                    results.append((p, cat, sub, proj_label, "global-antigravity", f"~/.gemini/{rel}"))

        # 커스텀 스킬
        custom_skills_dir = agy_dir / "skills"
        if custom_skills_dir.is_dir():
            for p in sorted(custom_skills_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
                if p.is_file() and not is_secret_or_blocked(p) and p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS:
                    rel = _nfc(p.relative_to(GEMINI_HOME).as_posix())
                    results.append((p, "skill", "antigravity-skill", proj_label, "global-antigravity", f"~/.gemini/{rel}"))

    return results


def _scan_codex_global() -> list[tuple[Path, str, str, str, str, str]]:
    """
    역할:
        `~/.codex` 경로에서 세션 인덱스(`session_index.jsonl`)와 커스텀 스킬(`skills/**`)을 스캔합니다.
    반환값:
        list[tuple[Path, str, str, str, str, str]]: 스캔된 글로벌 Codex 자산 튜플 리스트
    """
    results: list[tuple[Path, str, str, str, str, str]] = []
    if not CODEX_HOME.exists():
        return results

    sess_idx = CODEX_HOME / "session_index.jsonl"
    with contextlib.suppress(OSError):
        if sess_idx.is_file() and not is_secret_or_blocked(sess_idx) and sess_idx.stat().st_size > 0:
            results.append((sess_idx, "prompt", "codex-session-index", "global-codex", "global-codex", "~/.codex/session_index.jsonl"))

    skills_dir = CODEX_HOME / "skills"
    if skills_dir.is_dir():
        for p in sorted(skills_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
            if not p.is_file() or is_secret_or_blocked(p) or should_skip_path(p, skills_dir):
                continue
            with contextlib.suppress(OSError):
                if p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS and p.stat().st_size > 0:
                    rel = _nfc(p.relative_to(CODEX_HOME).as_posix())
                    results.append((p, "skill", "global-codex-skill", "global-codex", "global-codex", f"~/.codex/{rel}"))

    return results


def _scan_cursor_global() -> list[tuple[Path, str, str, str, str, str]]:
    """
    역할:
        `~/.cursor` 경로에서 에이전트 정의(`agents/`), 스킬 문서(`skills-cursor/*/SKILL.md`),
        프로젝트 규칙(`projects/*/rules/`)을 스캔합니다. (`node_modules`, `sdk/*.d.ts` 등 노이즈 제외)
    반환값:
        list[tuple[Path, str, str, str, str, str]]: 스캔된 글로벌 Cursor 자산 튜플 리스트
    """
    results: list[tuple[Path, str, str, str, str, str]] = []
    if not CURSOR_HOME.exists():
        return results

    agents_dir = CURSOR_HOME / "agents"
    if agents_dir.is_dir():
        for p in sorted(agents_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
            with contextlib.suppress(OSError):
                if p.is_file() and not is_secret_or_blocked(p) and p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS and p.stat().st_size > 0:
                    rel = _nfc(p.relative_to(CURSOR_HOME).as_posix())
                    results.append((p, "agent", "global-cursor-agent", "global-cursor", "global-cursor", f"~/.cursor/{rel}"))

    skills_dir = CURSOR_HOME / "skills-cursor"
    if skills_dir.is_dir():
        for p in sorted(skills_dir.glob("*/SKILL.md"), key=lambda x: (_nfc(str(x)), str(x))):
            with contextlib.suppress(OSError):
                if p.is_file() and not is_secret_or_blocked(p) and p.stat().st_size > 0:
                    rel = _nfc(p.relative_to(CURSOR_HOME).as_posix())
                    results.append((p, "skill", "global-cursor-skill", "global-cursor", "global-cursor", f"~/.cursor/{rel}"))

    projects_dir = CURSOR_HOME / "projects"
    if projects_dir.is_dir():
        for rules_dir in sorted(projects_dir.glob("*/rules"), key=lambda x: (_nfc(str(x)), str(x))):
            if not rules_dir.is_dir():
                continue
            for p in sorted(rules_dir.rglob("*"), key=lambda x: (_nfc(str(x)), str(x))):
                with contextlib.suppress(OSError):
                    if p.is_file() and not is_secret_or_blocked(p) and p.suffix.lower() in ALLOWED_SKILL_HOOK_EXTS and p.stat().st_size > 0:
                        rel = _nfc(p.relative_to(CURSOR_HOME).as_posix())
                        results.append((p, "agent", "cursor-project-rule", "global-cursor", "global-cursor", f"~/.cursor/{rel}"))

    return results


def scan_global_ai_dirs() -> list[tuple[Path, str, str, str, str, str]]:
    """
    역할:
        글로벌 AI 디렉터리(`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`) 전체를 통합 스캔합니다.
    반환값:
        list[tuple[Path, str, str, str, str, str]]: 글로벌 AI 수집 후보 리스트
    """
    return _scan_claude_global() + _scan_antigravity_global() + _scan_codex_global() + _scan_cursor_global()


# ==============================================================================
# [섹션 5] 프롬프트 전수 추출기 (PROMPT EXTRACTOR)
# ==============================================================================

def _parse_timestamp(raw_ts: object, fallback_mtime: float = 0.0) -> tuple[str, float]:
    """
    역할:
        정수(밀리초/초), 실수(초), ISO-8601 문자열 형태의 타임스탬프를
        로컬 시각 문자열(`YYYY-MM-DD HH:MM:SS`)과 정렬용 Unix 타임스탬프(`float`)로 변환합니다.
    매개변수:
        raw_ts (object)       : JSONL에서 읽은 원본 타임스탬프 값 (int, float, str, None 등)
        fallback_mtime (float): 타임스탬프 파싱 실패 시 사용할 파일 수정 시각(mtime)
    반환값:
        tuple[str, float]: `(포맷팅된_시각_문자열, unix_timestamp_초)`
    """
    if isinstance(raw_ts, (int, float)):
        ts_val = float(raw_ts)
        if ts_val > 1e11:
            ts_val /= 1000.0
        with contextlib.suppress(OSError, OverflowError, ValueError):
            return datetime.fromtimestamp(ts_val, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M:%S"), ts_val
    elif isinstance(raw_ts, str) and raw_ts.strip():
        s = raw_ts.strip()
        with contextlib.suppress(OSError, OverflowError, ValueError):
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is not None:
                dt = dt.astimezone()
            return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()

    if fallback_mtime > 0:
        return datetime.fromtimestamp(fallback_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M:%S"), fallback_mtime
    return "unknown", 0.0


def _normalize_project_label(raw_proj: str) -> str:
    """
    역할:
        절대 경로에 포함된 사용자 홈 디렉터리 접두사(`/Users/...`)를 `~/`로 축약하고 NFC로 정규화합니다.
    매개변수:
        raw_proj (str): 원본 프로젝트 경로 문자열
    반환값:
        str: `~/`로 축약된 프로젝트 경로 문자열
    """
    if not raw_proj:
        return "unknown"
    norm_proj = _nfc(raw_proj)
    home_str = _nfc(str(Path.home()))
    if norm_proj.startswith(home_str):
        rel = norm_proj[len(home_str):].lstrip("/")
        return f"~/{rel}" if rel else "~"
    return norm_proj


def _extract_user_text_from_claude_message(msg: object) -> str:
    """
    역할:
        Claude 프로젝트 트랜스크립트의 `message` 필드에서 도구 실행 결과(`tool_result`)를 제외하고
        실제 사용자가 입력한 텍스트(`type == "text"` 또는 문자열)만 추출합니다.
    매개변수:
        msg (object): JSONL 레코드의 `message` 객체
    반환값:
        str: 추출된 순수 사용자 프롬프트 문자열 (없으면 빈 문자열 `""`)
    """
    if not isinstance(msg, dict):
        return ""
    content = msg.get("content", "")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        texts = [
            str(block.get("text", ""))
            for block in content
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        return "\n".join(t for t in texts if t).strip()
    return ""


def _read_sqlite_readonly(db_path: Path, query: str) -> list[tuple]:
    """
    역할:
        SQLite 데이터베이스를 읽기 전용 URI 모드(`mode=ro`)로 안전하게 열어 쿼리 결과를 반환합니다.
        파일이 없거나 테이블 스키마가 다르거나 손상된 경우 예외를 삼키고 빈 리스트를 반환합니다.
    """
    if not db_path.is_file():
        return []
    for uri_suffix in ("mode=ro&immutable=1", "mode=ro"):
        with (
            contextlib.suppress(sqlite3.Error, OSError),
            contextlib.closing(sqlite3.connect(f"file:{db_path}?{uri_suffix}", uri=True)) as con,
        ):
            return con.execute(query).fetchall()
    return []


def _extract_codex_text(content: object) -> str:
    """
    역할:
        Codex `userMessage` 또는 rollout `response_item`의 `content` 필드에서 순수 텍스트 블록만 추출합니다.
    """
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") in {"text", "input_text"}:
                txt = str(block.get("text") or "").strip()
                if txt:
                    parts.append(txt)
        return "\n".join(parts).strip()
    return ""


def _normalize_cursor_project_slug(slug: str) -> str:
    """
    역할:
        `~/.cursor/projects/<slug>`의 하이픈 인코딩 디렉터리명을 사람이 읽기 쉬운 `~/...` 경로로 정리합니다.
    """
    home_parts = [p for p in Path.home().parts if p != "/"]
    home_prefix = "-".join(home_parts).replace("_", "-") + "-"
    norm_slug = _nfc(slug).replace("_", "-")
    if norm_slug.startswith(home_prefix):
        rest = _nfc(slug)[len(home_prefix):]
        return f"~/{rest}" if rest else "~"
    return f"~/.cursor/projects/{_nfc(slug)}"



def load_existing_prompt_records(dataset_path: Path) -> list[PromptRecord]:  # ---- 10
    """
    역할:
        이전 수집에서 생성된 `prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl`을 미리 읽어옵니다.
        Claude(30일 기본 TTL)·Cursor 등이 오래된 원본 로그를 자동 정리하더라도 과거 프롬프트가
        `~/central-docs`에서 영구 유실되지 않도록 합집합 병합(Append-only)에 사용합니다.
    """
    records: list[PromptRecord] = []
    if not dataset_path.is_file():
        return records
    try:
        with dataset_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                    obj = json.loads(line)
                    text = str(obj.get("prompt_text") or "").strip()
                    if not text:
                        continue
                    records.append(
                        PromptRecord(
                            timestamp_iso=str(obj.get("timestamp_iso") or "unknown"),
                            sort_ts=float(obj.get("sort_ts") or 0.0),
                            tool=str(obj.get("tool") or "Unknown"),
                            channel=str(obj.get("channel") or "archive"),
                            project=str(obj.get("project") or "unknown"),
                            session_id=str(obj.get("session_id") or "-"),
                            source_path=str(obj.get("source_path") or str(dataset_path)),
                            prompt_text=text,
                        )
                    )
    except OSError:
        return []
    return records


def _merge_prompt_records(
    primary_records: list[PromptRecord],
    secondary_records: list[PromptRecord] | None = None,
) -> list[PromptRecord]:
    """
    역할:
        라이브 추출 프롬프트(`primary_records`)와 직전 아카이브 승계 프롬프트(`secondary_records`)를
        동일한 시간창 중복 제거 규칙(동일 채널 1초, 타 채널 300초, `[Pasted text #]` 120초)으로
        병합하고 결정적 키 순으로 정렬합니다.
    """
    merged: list[PromptRecord] = []
    seen_entries: dict[tuple[str, str], list[tuple[float, str]]] = {}
    session_timestamps: dict[tuple[str, str], list[float]] = {}

    def _add(rec: PromptRecord) -> None:
        cleaned = _nfc(rec.prompt_text.strip())
        if not cleaned or cleaned.startswith(INTERNAL_MESSAGE_PREFIXES):
            return
        if cleaned in SYSTEM_INTERRUPT_MARKERS:
            return
        if cleaned.lower() in TRIVIAL_CLI_COMMANDS:
            return
        if PURE_PASTED_PLACEHOLDER_RE.match(cleaned):
            return
        if rec.project.startswith(("/private/tmp/", "/tmp/")):
            return

        sid = rec.session_id or "-"
        norm_text = " ".join(cleaned.split())
        if rec.channel == "history.jsonl" and "[Pasted text #" in cleaned and sid != "-":
            existing_ts_list = session_timestamps.get((rec.tool, sid), [])
            if any(abs(rec.sort_ts - ets) <= 120 for ets in existing_ts_list):
                return

        text_key = (rec.tool, norm_text)
        prev_list = seen_entries.setdefault(text_key, [])
        for prev_ts, prev_channel in prev_list:
            if prev_channel == rec.channel and abs(rec.sort_ts - prev_ts) <= 1.0:
                return
            if prev_channel != rec.channel and abs(rec.sort_ts - prev_ts) <= 300.0:
                return
        prev_list.append((rec.sort_ts, rec.channel))

        if sid != "-":
            session_timestamps.setdefault((rec.tool, sid), []).append(rec.sort_ts)

        merged.append(
            PromptRecord(
                timestamp_iso=rec.timestamp_iso,
                sort_ts=rec.sort_ts,
                tool=rec.tool,
                channel=rec.channel,
                project=rec.project,
                session_id=sid,
                source_path=rec.source_path,
                prompt_text=cleaned,
            )
        )

    for rec in primary_records:
        _add(rec)
    if secondary_records:
        for rec in secondary_records:
            _add(rec)

    merged.sort(
        key=lambda r: (
            r.sort_ts,
            r.tool,
            r.session_id,
            r.channel,
            r.project,
            r.source_path,
            r.prompt_text,
        )
    )
    return merged


def extract_all_prompt_records(existing_records: list[PromptRecord] | None = None) -> list[PromptRecord]:
    """
    역할:
        Claude Code, Antigravity CLI, Antigravity IDE의 모든 히스토리 및 세션 트랜스크립트에서
        사용자가 입력한 프롬프트 기록들을 전수 추출하고 노이즈 및 채널 간 중복을 제거합니다.
    동작 흐름:
        1) 원본 전문이 보존된 트랜스크립트(`~/.claude/projects`, `~/.gemini/*/brain`)를 먼저 스캔하고,
           `history.jsonl`을 보조로 병합하여 `[Pasted text #1 +N lines]` 축약본 대신 전문이 보존되도록 합니다.
        2) 서브에이전트 위임 로그(`subagents/agent-*.jsonl`), 내부 핸드백/UDS/bash출력(`INTERNAL_MESSAGE_PREFIXES`),
           중단 마커(`SYSTEM_INTERRUPT_MARKERS`), 단순 제어 명령(`TRIVIAL_CLI_COMMANDS`), 임시 테스트 폴더(`/private/tmp`)를 필터링합니다.
        3) 서로 다른 채널 간(`transcript` vs `history.jsonl`/`hook-session`)에는 5분(300초) 이내 동일 프롬프트를
           중복 제거하고, 동일 채널 내에서는 1초 이내 중복 이벤트만 제거하여 실제 사용자의 반복 지시 턴을 보존합니다.
    반환값:
        list[PromptRecord]: 시간순 정렬된 고유 사용자 프롬프트 레코드 리스트
    """
    records: list[PromptRecord] = []
    seen_entries: dict[tuple[str, str], list[tuple[float, str]]] = {}
    session_timestamps: dict[tuple[str, str], list[float]] = {}

    def add_record(
        ts_iso: str,
        sort_ts: float,
        tool: str,
        channel: str,
        project: str,
        session_id: str,
        source_path: str,
        prompt_text: str,
    ) -> None:
        cleaned = _nfc(prompt_text.strip())
        if not cleaned or cleaned.startswith(INTERNAL_MESSAGE_PREFIXES):
            return
        if cleaned in SYSTEM_INTERRUPT_MARKERS:
            return
        if cleaned.lower() in TRIVIAL_CLI_COMMANDS:
            return
        if PURE_PASTED_PLACEHOLDER_RE.match(cleaned):
            return
        if project.startswith(("/private/tmp/", "/tmp/")):
            return

        sid = session_id or "-"
        norm_text = " ".join(cleaned.split())

        if channel == "history.jsonl" and "[Pasted text #" in cleaned and sid != "-":  # ---- 11
            existing_ts_list = session_timestamps.get((tool, sid), [])
            if any(abs(sort_ts - ets) <= 120 for ets in existing_ts_list):
                return

        text_key = (tool, norm_text)
        prev_list = seen_entries.setdefault(text_key, [])
        for prev_ts, prev_channel in prev_list:
            if prev_channel == channel and abs(sort_ts - prev_ts) <= 1.0:  # ---- 12
                return
            if prev_channel != channel and abs(sort_ts - prev_ts) <= 300.0:
                return
        prev_list.append((sort_ts, channel))

        if sid != "-":
            session_timestamps.setdefault((tool, sid), []).append(sort_ts)

        records.append(
            PromptRecord(
                timestamp_iso=ts_iso,
                sort_ts=sort_ts,
                tool=tool,
                channel=channel,
                project=_normalize_project_label(project),
                session_id=sid,
                source_path=source_path,
                prompt_text=cleaned,
            )
        )

    # 1) Claude 프로젝트별 세션 트랜스크립트 (~/.claude/projects/**/*.jsonl 및 transcript_backups) — 전문 우선 확보 (서브에이전트 제외)
    claude_transcript_files: list[Path] = []
    claude_projects_dir = CLAUDE_HOME / "projects"  # ---- 13
    if claude_projects_dir.is_dir():
        claude_transcript_files.extend(sorted(claude_projects_dir.rglob("*.jsonl"), key=lambda x: (_nfc(str(x)), str(x))))
    transcript_backups_dir = CLAUDE_HOME / "hooks-logs" / "transcript_backups"
    if transcript_backups_dir.is_dir():
        claude_transcript_files.extend(sorted(transcript_backups_dir.glob("*.jsonl"), key=lambda x: (_nfc(str(x)), str(x))))

    for jf in claude_transcript_files:
        if not jf.is_file() or "subagents" in jf.parts or jf.name.startswith("agent-") or is_secret_or_blocked(jf):
            continue
        try:
            mtime = jf.stat().st_mtime
            last_cwd = "global-claude"
            with jf.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                        obj = json.loads(line)
                        if obj.get("cwd"):
                            last_cwd = str(obj["cwd"])
                        if obj.get("type") != "user" or obj.get("isMeta"):
                            continue
                        text = _extract_user_text_from_claude_message(obj.get("message"))
                        if not text:
                            continue
                        ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                        add_record(
                            ts_iso, sort_ts, "Claude Code", "project-transcript",
                            last_cwd,
                            str(obj.get("sessionId") or jf.stem),
                            str(jf),
                            text,
                        )
        except OSError:
            continue

    # 2) Claude 훅 세션 로그 (~/.claude/hooks-logs/sessions/*.jsonl)
    hook_sessions_dir = CLAUDE_HOME / "hooks-logs" / "sessions"
    if hook_sessions_dir.is_dir():
        for hf in sorted(hook_sessions_dir.glob("*.jsonl"), key=lambda x: (_nfc(str(x)), str(x))):
            if not hf.is_file() or is_secret_or_blocked(hf):
                continue
            try:
                mtime = hf.stat().st_mtime
                session_cwd = "global-claude"
                with hf.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                            obj = json.loads(line)
                            if obj.get("event") == "session_start" and obj.get("cwd"):
                                session_cwd = str(obj["cwd"])
                            elif obj.get("event") == "prompt":
                                if obj.get("cwd"):
                                    session_cwd = str(obj["cwd"])
                                ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                                add_record(
                                    ts_iso, sort_ts, "Claude Code", "hook-session",
                                    session_cwd, hf.stem, str(hf), str(obj.get("prompt") or ""),
                                )
            except OSError:
                continue

    # 3) Claude 전역 history.jsonl (트랜스크립트에 없는 세션 보완)
    claude_hist = CLAUDE_HOME / "history.jsonl"
    if claude_hist.is_file() and not is_secret_or_blocked(claude_hist):
        with contextlib.suppress(OSError):
            mtime = claude_hist.stat().st_mtime
            with claude_hist.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                        obj = json.loads(line)
                        ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                        add_record(
                            ts_iso, sort_ts, "Claude Code", "history.jsonl",
                            str(obj.get("project") or "global-claude"),
                            str(obj.get("sessionId") or "-"),
                            str(claude_hist),
                            str(obj.get("display") or ""),
                        )

    # 4) Antigravity CLI & IDE (brain/**/transcript*.jsonl 우선 스캔 후 history.jsonl 보완)
    if GEMINI_HOME.exists():
        ws_re = re.compile(r"(?:Active Workspaces:\s*\n-\s*|Command Working Directory:\s*)(\S+)")
        for agy_name, tool_label in (("antigravity-cli", "Antigravity CLI"), ("antigravity", "Antigravity IDE")):
            agy_dir = GEMINI_HOME / agy_name
            if not agy_dir.is_dir():
                continue

            # history.jsonl에서 conversationId -> workspace 매핑 선추출
            conv_workspace_map: dict[str, str] = {}
            hist_f = agy_dir / "history.jsonl"
            if hist_f.is_file() and not is_secret_or_blocked(hist_f):
                with contextlib.suppress(OSError), hist_f.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                            obj = json.loads(line)
                            cid = str(obj.get("conversationId") or "")
                            ws_val = str(obj.get("workspace") or "")
                            if cid and ws_val:
                                conv_workspace_map[cid] = ws_val

            brain_dir = agy_dir / "brain"
            if brain_dir.is_dir():
                try:
                    conv_dirs = sorted(brain_dir.iterdir(), key=lambda x: (_nfc(str(x)), str(x)))
                except OSError:
                    conv_dirs = []
                for conv_dir in conv_dirs:
                    if not conv_dir.is_dir():
                        continue
                    logs_dir = conv_dir / ".system_generated" / "logs"
                    trans_file = logs_dir / "transcript_full.jsonl"  # ---- 14
                    if not trans_file.is_file():
                        trans_file = logs_dir / "transcript.jsonl"
                    if not trans_file.is_file() or is_secret_or_blocked(trans_file):
                        continue

                    try:
                        mtime = trans_file.stat().st_mtime
                        conv_id = conv_dir.name
                        conv_proj = conv_workspace_map.get(conv_id)
                        with trans_file.open("r", encoding="utf-8", errors="replace") as f:
                            for line in f:
                                with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                                    obj = json.loads(line)
                                    raw_content = str(obj.get("content") or "")
                                    if not conv_proj and ("Active Workspaces:" in raw_content or "Command Working Directory:" in raw_content):
                                        m_ws = ws_re.search(raw_content)
                                        if m_ws:
                                            conv_proj = m_ws.group(1)
                                    if obj.get("type") != "USER_INPUT":
                                        continue
                                    match = USER_REQUEST_RE.search(raw_content)
                                    text = match.group(1).strip() if match else raw_content.strip()
                                    ts_iso, sort_ts = _parse_timestamp(obj.get("created_at"), mtime)
                                    add_record(
                                        ts_iso, sort_ts, tool_label, "brain-transcript",
                                        conv_proj or f"~/.gemini/{agy_name}/brain/{conv_id[:8]}",
                                        conv_id, str(trans_file), text,
                                    )
                    except OSError:
                        continue

            if hist_f.is_file() and not is_secret_or_blocked(hist_f):
                with contextlib.suppress(OSError):
                    mtime = hist_f.stat().st_mtime
                    with hist_f.open("r", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                                obj = json.loads(line)
                                ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                                add_record(
                                    ts_iso, sort_ts, tool_label, "history.jsonl",
                                    str(obj.get("workspace") or f"~/.gemini/{agy_name}"),
                                    str(obj.get("conversationId") or "-"),
                                    str(hist_f),
                                    str(obj.get("display") or ""),
                                )

    # 5) Codex CLI (state_5.sqlite + thread_history_1.sqlite + sessions/**/*.jsonl)  # ---- 15
    if CODEX_HOME.exists():
        codex_cwd_map: dict[str, str] = {}
        state_db = CODEX_HOME / "state_5.sqlite"
        for tid, cwd in _read_sqlite_readonly(state_db, "SELECT id, cwd FROM threads ORDER BY id ASC"):
            if tid and cwd:
                codex_cwd_map[str(tid)] = str(cwd)

        hist_db = CODEX_HOME / "thread_history_1.sqlite"
        if hist_db.is_file():
            with contextlib.suppress(OSError):
                mtime = hist_db.stat().st_mtime
                for tid, created_ms, item_json in _read_sqlite_readonly(
                    hist_db,
                    "SELECT thread_id, created_at_ms, item_json FROM thread_items "
                    "WHERE item_type = 'userMessage' ORDER BY created_at_ms ASC, thread_id ASC",
                ):
                    with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                        payload = json.loads(str(item_json))
                        text = _extract_codex_text(payload.get("content"))
                        if not text:
                            continue
                        ts_iso, sort_ts = _parse_timestamp(created_ms, mtime)
                        add_record(
                            ts_iso, sort_ts, "Codex", "codex-sqlite",
                            codex_cwd_map.get(str(tid), "global-codex"),
                            str(tid or "-"), str(hist_db), text,
                        )

        codex_sessions_dir = CODEX_HOME / "sessions"
        if codex_sessions_dir.is_dir():
            for jf in sorted(codex_sessions_dir.rglob("*.jsonl"), key=lambda x: (_nfc(str(x)), str(x))):
                if not jf.is_file() or is_secret_or_blocked(jf):
                    continue
                try:
                    mtime = jf.stat().st_mtime
                    sess_id = jf.stem
                    sess_cwd = "global-codex"
                    with jf.open("r", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                                obj = json.loads(line)
                                etype = obj.get("type")
                                payload = obj.get("payload")
                                if etype == "session_meta" and isinstance(payload, dict):
                                    if payload.get("id"):
                                        sess_id = str(payload["id"])
                                    if payload.get("cwd"):
                                        sess_cwd = str(payload["cwd"])
                                    elif sess_id in codex_cwd_map:
                                        sess_cwd = codex_cwd_map[sess_id]
                                elif etype == "response_item" and isinstance(payload, dict):
                                    if payload.get("type") == "message" and payload.get("role") == "user":
                                        text = _extract_codex_text(payload.get("content"))
                                        if not text:
                                            continue
                                        ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                                        add_record(
                                            ts_iso, sort_ts, "Codex", "codex-session",
                                            sess_cwd, sess_id, str(jf), text,
                                        )
                except OSError:
                    continue

    # 6) Cursor (~/.cursor/projects/*/agent-transcripts/**/*.jsonl)
    cursor_projects_dir = CURSOR_HOME / "projects"
    if cursor_projects_dir.is_dir():
        for jf in sorted(cursor_projects_dir.rglob("agent-transcripts/**/*.jsonl"), key=lambda x: (_nfc(str(x)), str(x))):
            if not jf.is_file() or is_secret_or_blocked(jf):
                continue
            try:
                mtime = jf.stat().st_mtime
                rel_parts = jf.relative_to(cursor_projects_dir).parts
                proj_label = _normalize_cursor_project_slug(rel_parts[0]) if rel_parts else "global-cursor"
                with jf.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                            obj = json.loads(line)
                            if obj.get("role") != "user":
                                continue
                            raw_text = _extract_user_text_from_claude_message(obj.get("message"))
                            if not raw_text:
                                continue
                            m_q = CURSOR_QUERY_RE.search(raw_text)
                            text = m_q.group(1).strip() if m_q else raw_text.strip()
                            ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                            add_record(
                                ts_iso, sort_ts, "Cursor", "cursor-transcript",
                                proj_label, jf.stem, str(jf), text,
                            )
            except OSError:
                continue

    # 7) 기존 아카이브(Append-only) 레코드 병합: 원본이 TTL 삭제돼도 과거 기록 보존
    if existing_records:
        for rec in existing_records:
            add_record(
                rec.timestamp_iso, rec.sort_ts, rec.tool, rec.channel,
                rec.project, rec.session_id, rec.source_path, rec.prompt_text,
            )

    records.sort(
        key=lambda r: (
            r.sort_ts,
            r.tool,
            r.session_id,
            r.channel,
            r.project,
            r.source_path,
            r.prompt_text,
        )
    )
    return records


# ==============================================================================
# [섹션 6] 아카이브 및 통합 인덱스 생성기 (ARCHIVE & INDEX WRITERS)
# ==============================================================================

def compute_sha256(path: Path) -> str:
    """
    역할:
        파일 내용을 64KB 청크 단위로 읽어 SHA-256 해시 앞 16자리를 반환합니다.
    매개변수:
        path (Path): 해시를 계산할 대상 파일 경로
    반환값:
        str: 16자리 16진수 해시 문자열
    """
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def format_size(num_bytes: int) -> str:
    """
    역할:
        바이트 단위 파일 크기를 사람이 읽기 쉬운 `B`, `KB`, `MB` 문자열로 변환합니다.
    매개변수:
        num_bytes (int): 파일 크기(바이트)
    반환값:
        str: 포맷팅된 크기 문자열 (예: `'4.2 KB'`)
    """
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def _to_file_uri(path_or_str: Path | str) -> str:
    """
    역할:
        파일 경로 내에 공백이나 괄호가 포함되어 있어도 CommonMark / GFM 마크다운 링크(`[...](file://...)`)가
        깨지지 않도록 공백 등을 퍼센트 인코딩(`%20`)한 `file://` URI를 반환하며, 로컬 OS 계정명을 비식별화합니다.
    매개변수:
        path_or_str (Path | str): 변환할 절대 경로
    반환값:
        str: `file:///...` 형태의 마크다운 안전 URI 문자열
    """
    raw_in = _nfc(str(path_or_str))
    if raw_in.startswith("~/"):
        raw_in = "/Users/coralstay/" + raw_in[2:]
    elif raw_in == "~":
        raw_in = "/Users/coralstay"
    masked = _mask_home_username(raw_in, for_uri=True)
    raw = (
        masked.replace(" ", "%20")
        .replace("(", "%28")
        .replace(")", "%29")
        .replace("[", "%5B")
        .replace("]", "%5D")
        .replace("\n", "%0A")
        .replace("\r", "%0D")
    )
    return f"file://{raw}"


def _escape_md_table(text: str) -> str:
    """
    역할:
        마크다운 테이블 셀 내부에 파이프(`|`)나 줄바꿈이 들어가 표 레이아웃이 깨지는 것을 방지합니다.
    매개변수:
        text (str): 원본 셀 문자열
    반환값:
        str: 파이프와 개행이 이스케이프된 문자열
    """
    return _nfc(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _wrap_markdown_code_block(text: str, lang: str = "text") -> list[str]:
    """
    역할:
        프롬프트 본문(`text`) 내부에 코드블록(예: ```c ... ```)이 포함되어 있을 때
        외곽 마크다운 코드블록 펜스가 조기 종료되지 않도록 본문 내 최대 연속 백틱 수보다
        1개 더 긴 백틱 펜스(최소 3개)로 안전하게 감쌉니다.
    매개변수:
        text (str): 코드블록으로 감쌀 본문 텍스트
        lang (str): 코드블록 언어 지정자 (기본값: 'text')
    반환값:
        list[str]: `[여는_펜스, 본문, 닫는_펜스]` 문자열 리스트
    """
    max_ticks = max((len(m.group(0)) for m in BACKTICK_RUN_RE.finditer(text)), default=0)
    fence = "`" * max(3, max_ticks + 1)
    return [f"{fence}{lang}", text, fence]


def write_codex_memories_goals_archive(
    target_dir: Path,
    sanitize: bool = True,
    custom_rules: list[tuple[str, str, str]] | None = None,
    redaction_stats: dict[str, int] | None = None,
) -> list[CollectedItem]:
    """
    역할:
        `~/.codex/memories_1.sqlite`(`stage1_outputs`)와 `~/.codex/goals_1.sqlite`(`thread_goals`)의
        레코드를 읽기 전용으로 추출해 `decision__EXTRACTED__CODEX_MEMORIES_GOALS.md` 아카이브를 생성합니다.
    """
    if not CODEX_HOME.exists():
        return []

    mem_rows = _read_sqlite_readonly(
        CODEX_HOME / "memories_1.sqlite",
        "SELECT thread_id, raw_memory, rollout_summary, generated_at FROM stage1_outputs ORDER BY generated_at DESC, thread_id ASC",
    )
    goal_rows = _read_sqlite_readonly(
        CODEX_HOME / "goals_1.sqlite",
        "SELECT thread_id, goal_id, objective, status FROM thread_goals ORDER BY thread_id ASC, goal_id ASC",
    )

    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    out_path = target_dir / "decision__EXTRACTED__CODEX_MEMORIES_GOALS.md"
    lines: list[str] = [
        "# 🧠 Codex 메모리 및 목표 아카이브 (`~/.codex/*.sqlite`)",
        "",
        f"- **추출 일시**: `{now_str}`",
        f"- **메모리 (`memories_1.sqlite`)**: **{len(mem_rows)}건**",
        f"- **목표 (`goals_1.sqlite`)**: **{len(goal_rows)}건**",
        "",
        "## 1. Codex 메모리 (`stage1_outputs`)",
        "",
    ]
    if not mem_rows:
        lines.append("- _기록된 Codex 메모리가 아직 없습니다._")
    else:
        for tid, raw_mem, summary, gen_at in mem_rows:
            ts_iso, _ = _parse_timestamp(gen_at, 0.0)
            s_txt = sanitize_public_text(str(summary), custom_rules, redaction_stats) if sanitize else str(summary)
            m_txt = sanitize_public_text(str(raw_mem), custom_rules, redaction_stats) if sanitize else str(raw_mem)
            lines.extend([
                f"### Thread `{tid}` (`{ts_iso}`)",
                "",
                f"- **요약**: {s_txt}",
                "",
                *_wrap_markdown_code_block(m_txt, "text"),
                "",
            ])

    lines.extend(["", "## 2. Codex 목표 (`thread_goals`)", ""])
    if not goal_rows:
        lines.append("- _기록된 Codex 목표가 아직 없습니다._")
    else:
        lines.extend(["| Thread ID | Goal ID | 상태 | 목표 |", "| :--- | :--- | :--- | :--- |"])
        for tid, gid, obj_txt, status in goal_rows:
            o_clean = sanitize_public_text(str(obj_txt), custom_rules, redaction_stats) if sanitize else str(obj_txt)
            lines.append(f"| `{tid}` | `{gid}` | `{status}` | {_escape_md_table(o_clean)} |")

    _write_text_atomic_if_changed(out_path, "\n".join(lines) + "\n", ignore_timestamp_line=True)
    stat = out_path.stat()
    return [
        CollectedItem(
            category="decision",
            subcategory="codex-memory-goal",
            project="global-codex",
            origin_scope="global-codex",
            source_path=_mask_home_username(str(CODEX_HOME)) if sanitize else str(CODEX_HOME),
            display_rel_path="~/.codex/{memories_1,goals_1}.sqlite",
            flat_filename=out_path.name,
            extension=".md",
            size_bytes=stat.st_size,
            modified_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M"),
            sha256=compute_sha256(out_path),
        )
    ]


def write_extracted_prompt_archives(target_dir: Path, records: list[PromptRecord]) -> list[CollectedItem]:
    """
    역할:
        추출된 `PromptRecord` 리스트를 바탕으로 중앙 폴더에 3종의 마크다운 아카이브와
        1종의 정규화된 JSONL 데이터셋 파일을 생성하고, 이를 `CollectedItem` 목록으로 반환합니다.
    매개변수:
        target_dir (Path)          : 아카이브 파일을 저장할 중앙 폴더 경로 (~/central-docs)
        records (list[PromptRecord]): 추출 및 정렬된 프롬프트 레코드 리스트
    반환값:
        list[CollectedItem]: 생성된 4종 아카이브 파일의 `CollectedItem` 메타데이터 리스트
    """
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    created_files: list[tuple[Path, str, str]] = []

    claude_records = [r for r in records if r.tool == "Claude Code"]
    agy_records = [r for r in records if r.tool.startswith("Antigravity")]
    codex_records = [r for r in records if r.tool == "Codex"]
    cursor_records = [r for r in records if r.tool == "Cursor"]

    # 1) 전체 시계열 통합 마크다운
    timeline_path = target_dir / "prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md"
    t_lines: list[str] = [
        "# 💬 전체 AI 프롬프트 통합 시계열 아카이브 (Claude · Antigravity · Codex · Cursor)",
        "",
        f"- **추출 일시**: `{now_str}`",
        (
            f"- **총 고유 프롬프트 수**: **{len(records):,}건** "
            f"(Claude Code: {len(claude_records):,}건 / Antigravity: {len(agy_records):,}건 / "
            f"Codex: {len(codex_records):,}건 / Cursor: {len(cursor_records):,}건)"
        ),
        "- **추출 출처**: `~/.claude/**`, `~/.gemini/antigravity*/**`, `~/.codex/{thread_history_1.sqlite,sessions/**}`, `~/.cursor/projects/*/agent-transcripts/**`",
        "",
        "---",
        "",
    ]
    for idx, rec in enumerate(records, start=1):
        t_lines.extend([
            f"### #{idx} · `{rec.timestamp_iso}` · **{rec.tool}** (`{rec.project}`)",
            f"- **세션 ID**: `{rec.session_id}` | **채널**: `{rec.channel}` | **추출 원본**: [`{Path(rec.source_path).name}`]({_to_file_uri(rec.source_path)})",
            "",
            *_wrap_markdown_code_block(rec.prompt_text, "text"),
            "",
        ])
    _write_text_atomic_if_changed(timeline_path, "\n".join(t_lines), ignore_timestamp_line=True)
    created_files.append((timeline_path, "extracted-all-prompts-timeline", "~/.claude + ~/.gemini (전수 추출 시계열 통합본)"))

    # 2) Claude 프로젝트별 프롬프트 마크다운
    claude_md_path = target_dir / "prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md"
    by_proj: dict[str, list[PromptRecord]] = {}
    for r in claude_records:
        by_proj.setdefault(r.project, []).append(r)

    c_lines: list[str] = [
        "# 🤖 Claude Code 프로젝트별 프롬프트 아카이브",
        "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(claude_records):,}건**",
        "",
        "## 📦 프로젝트별 요약",
        "",
        "| 프로젝트 경로 | 프롬프트 수 |",
        "| :--- | ---: |",
    ]
    for proj in sorted(by_proj.keys()):
        c_lines.append(f"| `{_escape_md_table(proj)}` | **{len(by_proj[proj]):,}건** |")
    c_lines.extend(["", "---", ""])

    for proj in sorted(by_proj.keys()):
        proj_recs = by_proj[proj]
        c_lines.extend([f"## 📂 `{proj}` ({len(proj_recs):,}건)", ""])
        for i, rec in enumerate(proj_recs, start=1):
            c_lines.extend([
                f"#### [{i}] `{rec.timestamp_iso}` (세션: `{rec.session_id[:12]}` · [원본]({_to_file_uri(rec.source_path)}))",
                "",
                *_wrap_markdown_code_block(rec.prompt_text, "text"),
                "",
            ])
    _write_text_atomic_if_changed(claude_md_path, "\n".join(c_lines), ignore_timestamp_line=True)
    created_files.append((claude_md_path, "extracted-claude-prompts", "~/.claude/history.jsonl + projects/**/*.jsonl"))

    # 3) Antigravity & Gemini 세션별 프롬프트 마크다운
    agy_md_path = target_dir / "prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md"
    by_sess: dict[str, list[PromptRecord]] = {}
    agy_by_proj: dict[str, list[PromptRecord]] = {}
    for r in agy_records:
        by_sess.setdefault(r.session_id, []).append(r)
        agy_by_proj.setdefault(r.project, []).append(r)

    a_lines: list[str] = [
        "# 🚀 Antigravity & Gemini 프롬프트 아카이브",
        "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(agy_records):,}건**",
        "",
        "## 📦 프로젝트별 요약",
        "",
        "| 프로젝트 경로 | 프롬프트 수 |",
        "| :--- | ---: |",
    ]
    for proj in sorted(agy_by_proj.keys()):
        a_lines.append(f"| `{_escape_md_table(proj)}` | **{len(agy_by_proj[proj]):,}건** |")
    a_lines.extend(["", "---", ""])

    for sid, s_recs in sorted(by_sess.items(), key=lambda kv: kv[1][0].sort_ts):
        sess_proj = s_recs[0].project
        a_lines.extend([
            f"## 🧠 대화 세션 `{sid}` · `{sess_proj}` ({len(s_recs)}건 · `{s_recs[0].timestamp_iso}` ~ `{s_recs[-1].timestamp_iso}`)",
            "",
        ])
        for i, rec in enumerate(s_recs, start=1):
            a_lines.extend([
                f"#### [{i}] `{rec.timestamp_iso}` · `{rec.tool}` (`{rec.project}`) · [원본 로그]({_to_file_uri(rec.source_path)})",
                "",
                *_wrap_markdown_code_block(rec.prompt_text, "text"),
                "",
            ])
    _write_text_atomic_if_changed(agy_md_path, "\n".join(a_lines), ignore_timestamp_line=True)
    created_files.append((agy_md_path, "extracted-antigravity-prompts", "~/.gemini/antigravity*/history.jsonl + brain/**/transcript.jsonl"))

    # 3-b) Codex & Cursor 프롬프트 아카이브
    cc_records = codex_records + cursor_records
    cc_md_path = target_dir / "prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md"
    cc_lines: list[str] = [
        "# 🧭 Codex & Cursor 프롬프트 아카이브",
        "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(cc_records):,}건** (Codex: {len(codex_records):,}건 / Cursor: {len(cursor_records):,}건)",
        "",
        "---",
        "",
    ]
    if not cc_records:
        cc_lines.append("- _수집된 Codex/Cursor 프롬프트가 없습니다._")
    else:
        for i, rec in enumerate(cc_records, start=1):
            cc_lines.extend([
                f"#### [{i}] `{rec.timestamp_iso}` · **{rec.tool}** (`{rec.project}` · 세션: `{rec.session_id[:12]}` · [원본]({_to_file_uri(rec.source_path)}))",
                "",
                *_wrap_markdown_code_block(rec.prompt_text, "text"),
                "",
            ])
    _write_text_atomic_if_changed(cc_md_path, "\n".join(cc_lines), ignore_timestamp_line=True)
    created_files.append((cc_md_path, "extracted-codex-cursor-prompts", "~/.codex + ~/.cursor (프롬프트 아카이브)"))

    # 4) 정규화된 JSONL 통합 데이터셋
    dataset_path = target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl"
    dataset_body = "".join(json.dumps(asdict(rec), ensure_ascii=False) + "\n" for rec in records)
    _write_text_atomic_if_changed(dataset_path, dataset_body)
    created_files.append((dataset_path, "extracted-prompts-dataset", "~/.claude + ~/.gemini + ~/.codex + ~/.cursor (JSONL 통합 데이터셋)"))

    items: list[CollectedItem] = []
    for fpath, subcat, disp_rel in created_files:
        stat = fpath.stat()
        items.append(
            CollectedItem(
                category="prompt",
                subcategory=subcat,
                project="extracted-prompts",
                origin_scope="extracted-prompts",
                source_path=_mask_home_username(str(fpath)),
                display_rel_path=disp_rel,
                flat_filename=fpath.name,
                extension=fpath.suffix.lower(),
                size_bytes=stat.st_size,
                modified_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M"),
                sha256=compute_sha256(fpath),
            )
        )
    return items


SHOWCASE_MAX_MD_BYTES: int = 380 * 1024  # GitHub 마크다운 브라우저 렌더링 한계(512KB~1MB) 여유선


def _write_jsonl_records(path: Path, records: list[PromptRecord]) -> int:
    """정규화된 PromptRecord 리스트를 UTF-8 JSONL 파일로 기록하고 바이트 크기를 반환합니다."""
    body = "".join(json.dumps(asdict(rec), ensure_ascii=False) + "\n" for rec in records)
    _write_text_atomic_if_changed(path, body)
    return path.stat().st_size


def _write_chunked_tool_months(
    tool_dir: Path,
    tool_slug: str,
    tool_title: str,
    records: list[PromptRecord],
    max_md_bytes: int = SHOWCASE_MAX_MD_BYTES,
    jsonl_name: str | None = None,
) -> list[dict[str, object]]:
    """
    역할:
        특정 도구의 프롬프트 레코드를 연-월(`YYYY-MM`) 단위로 묶고,
        각 마크다운 파일이 `max_md_bytes`(기본 380 KB)를 넘지 않도록 자동 파트 분할해 기록합니다.
    반환값:
        list[dict[str, object]]: 생성된 각 마크다운 파일의 상대 경로·건수·기간·크기 메타데이터 목록
    """
    tool_dir.mkdir(parents=True, exist_ok=True)
    by_month: dict[str, list[PromptRecord]] = {}
    for rec in records:
        ym = rec.timestamp_iso[:7] if len(rec.timestamp_iso) >= 7 and rec.timestamp_iso[4] == "-" else "unknown"
        by_month.setdefault(ym, []).append(rec)

    header_reserve = 2048
    max_body_bytes = max(4096, max_md_bytes - header_reserve)
    written: list[dict[str, object]] = []

    for ym in sorted(by_month.keys()):
        month_recs = by_month[ym]
        blocks: list[tuple[PromptRecord, str, int]] = []
        for idx, rec in enumerate(month_recs, start=1):
            block_lines = [
                f"### #{idx} · `{rec.timestamp_iso}` · `{rec.project}`",
                "",
                f"- **도구**: `{rec.tool}` | **채널**: `{rec.channel}` | **세션**: `{rec.session_id[:16]}`",
                "",
                *_wrap_markdown_code_block(rec.prompt_text, "text"),
                "",
            ]
            block_str = "\n".join(block_lines)
            blocks.append((rec, block_str, len(block_str.encode("utf-8"))))

        chunks: list[list[tuple[PromptRecord, str, int]]] = []
        cur_chunk: list[tuple[PromptRecord, str, int]] = []
        cur_bytes = 0
        for item in blocks:
            b_size = item[2]
            if cur_chunk and cur_bytes + b_size > max_body_bytes:
                chunks.append(cur_chunk)
                cur_chunk = [item]
                cur_bytes = b_size
            else:
                cur_chunk.append(item)
                cur_bytes += b_size
        if cur_chunk:
            chunks.append(cur_chunk)

        total_parts = len(chunks)
        filenames = [
            f"{ym}.md" if total_parts == 1 else f"{ym}-part{p_idx}.md"
            for p_idx in range(1, total_parts + 1)
        ]

        for p_idx, chunk in enumerate(chunks, start=1):
            fname = filenames[p_idx - 1]
            out_path = tool_dir / fname
            first_ts = chunk[0][0].timestamp_iso
            last_ts = chunk[-1][0].timestamp_iso

            nav_parts = ["[← 프롬프트 쇼케이스 목차](../README.md)"]
            if total_parts > 1:
                if p_idx > 1:
                    nav_parts.append(f"[← 이전 파트](./{filenames[p_idx - 2]})")
                nav_parts.append(f"**Part {p_idx}/{total_parts}**")
                if p_idx < total_parts:
                    nav_parts.append(f"[다음 파트 →](./{filenames[p_idx]})")
            nav_bar = " · ".join(nav_parts)

            data_file = jsonl_name or f"{tool_slug}.jsonl"
            part_label = f" (Part {p_idx}/{total_parts})" if total_parts > 1 else ""
            lines: list[str] = [
                f"# {tool_title} 프롬프트 — `{ym}`{part_label}",
                "",
                nav_bar,
                "",
                f"- **수록 건수**: **{len(chunk):,}건** (해당 월 전체 `{len(month_recs):,}건`)",
                f"- **기간**: `{first_ts}` ~ `{last_ts}`",
                f"- **정형 Raw 데이터셋**: [`{data_file}`](../data/{data_file})",
                "",
                "---",
                "",
            ]
            for _, block_str, _ in chunk:
                lines.append(block_str)
            lines.extend(["---", "", nav_bar, ""])

            _write_text_atomic_if_changed(out_path, "\n".join(lines))
            written.append({
                "tool": tool_title,
                "tool_slug": tool_slug,
                "ym": ym,
                "part": p_idx,
                "total_parts": total_parts,
                "rel_path": f"./{tool_slug}/{fname}",
                "count": len(chunk),
                "first_ts": first_ts,
                "last_ts": last_ts,
                "size_bytes": out_path.stat().st_size,
            })

    return written


def write_public_prompts_showcase(
    target_dir: Path,
    records: list[PromptRecord],
    max_md_bytes: int = SHOWCASE_MAX_MD_BYTES,
) -> Path:
    """
    역할:
        GitHub 웹에서 브라우저 렌더링 한계 없이 모든 Claude Code · Antigravity 사용자 프롬프트를
        바로 열람·다운로드할 수 있도록 `prompts/` 공개 쇼케이스 디렉터리를 생성합니다.
        - `prompts/data/*.jsonl`: 기계 가독 정화 Raw 데이터셋 (Claude+Antigravity 통합/도구별/전체)
        - `prompts/claude/*.md`, `prompts/antigravity/*.md`: 380 KB 이하 월·파트별 분할 마크다운
        - `prompts/README.md`: 통계·스키마·월별 색인 대문 (GitHub 상대 경로 링크만 사용)
    """
    prompts_dir = target_dir / "prompts"
    data_dir = prompts_dir / "data"
    prompts_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    claude_recs = [r for r in records if r.tool == "Claude Code"]
    agy_recs = [r for r in records if r.tool.startswith("Antigravity")]
    ca_recs = [r for r in records if r.tool == "Claude Code" or r.tool.startswith("Antigravity")]
    other_recs = [r for r in records if r.tool != "Claude Code" and not r.tool.startswith("Antigravity")]

    ca_jsonl_sz = _write_jsonl_records(data_dir / "claude-and-antigravity.jsonl", ca_recs)
    claude_jsonl_sz = _write_jsonl_records(data_dir / "claude.jsonl", claude_recs)
    agy_jsonl_sz = _write_jsonl_records(data_dir / "antigravity.jsonl", agy_recs)
    all_jsonl_sz = _write_jsonl_records(data_dir / "all-tools.jsonl", records)

    claude_pages = _write_chunked_tool_months(
        prompts_dir / "claude", "claude", "Claude Code", claude_recs, max_md_bytes=max_md_bytes
    )
    agy_pages = _write_chunked_tool_months(
        prompts_dir / "antigravity", "antigravity", "Antigravity", agy_recs, max_md_bytes=max_md_bytes
    )
    other_pages: list[dict[str, object]] = []
    if other_recs:
        other_pages = _write_chunked_tool_months(
            prompts_dir / "other",
            "other",
            "Codex · Cursor",
            other_recs,
            max_md_bytes=max_md_bytes,
            jsonl_name="all-tools.jsonl",
        )

    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    date_span = f"`{ca_recs[0].timestamp_iso}` ~ `{ca_recs[-1].timestamp_iso}`" if ca_recs else "`-`"

    readme_lines: list[str] = [
        "# 💬 Claude Code · Antigravity 전체 사용자 프롬프트 공개 아카이브",
        "",
        "지금까지 작업하며 직접 작성한 **Claude Code**와 **Antigravity**의 모든 사용자 프롬프트를 전수 수집·중복 제거·민감정보 정화(Redaction)하여 공개하는 아카이브입니다.",
        "GitHub 웹 브라우저에서 깨짐 없이 바로 읽을 수 있도록 **모든 마크다운 파일을 400 KB 이하 월·파트별로 자동 분할**하고, 기계 분석용 **정형 JSONL 데이터셋**을 함께 제공합니다.",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **Claude Code + Antigravity 총합**: **{len(ca_recs):,}건** (기간: {date_span})",
        f"  - **Claude Code**: **{len(claude_recs):,}건** (`{len(claude_pages)}`개 마크다운 파일)",
        f"  - **Antigravity**: **{len(agy_recs):,}건** (`{len(agy_pages)}`개 마크다운 파일)",
        f"- **보조 도구 (Codex · Cursor 포함 전체)**: **{len(records):,}건** (보조 `{len(other_recs):,}건`)",
        "- **상위 아카이브**: [`central-docs` 루트](../README.md) · [`PROMPT_HIERARCHY.md`](../PROMPT_HIERARCHY.md) · [`COVERAGE_AUDIT.md`](../COVERAGE_AUDIT.md)",
        "",
        "---",
        "",
        "## 📦 1. 정형 Raw 데이터셋 (JSONL — 기계 분석 · RAG · 평가용)",
        "",
        "| 파일 | 범위 | 건수 | 크기 |",
        "| :--- | :--- | ---: | ---: |",
        f"| [`data/claude-and-antigravity.jsonl`](./data/claude-and-antigravity.jsonl) | **Claude Code + Antigravity 통합** | **{len(ca_recs):,}건** | {format_size(ca_jsonl_sz)} |",
        f"| [`data/claude.jsonl`](./data/claude.jsonl) | Claude Code 전용 | **{len(claude_recs):,}건** | {format_size(claude_jsonl_sz)} |",
        f"| [`data/antigravity.jsonl`](./data/antigravity.jsonl) | Antigravity 전용 | **{len(agy_recs):,}건** | {format_size(agy_jsonl_sz)} |",
        f"| [`data/all-tools.jsonl`](./data/all-tools.jsonl) | 전체 4개 도구 통합 (Codex · Cursor 포함) | **{len(records):,}건** | {format_size(all_jsonl_sz)} |",
        "",
        "**JSONL 1줄 스키마 (고정 8개 키)**:",
        "`timestamp_iso` · `sort_ts` · `tool` · `channel` · `project` · `session_id` · `source_path` · `prompt_text`",
        "",
        "---",
        "",
        "## 🤖 2. Claude Code 월별 프롬프트 (GitHub 웹 즉시 열람)",
        "",
        "| 연-월 | 파트 | 파일 | 건수 | 기간 | 크기 |",
        "| :--- | :---: | :--- | ---: | :--- | ---: |",
    ]
    if not claude_pages:
        readme_lines.append("| `-` | `-` | _수록된 Claude Code 프롬프트 없음_ | 0건 | `-` | 0 B |")
    else:
        for pg in claude_pages:
            part_txt = f"{pg['part']}/{pg['total_parts']}" if int(pg["total_parts"]) > 1 else "단일"
            readme_lines.append(
                f"| `{pg['ym']}` | {part_txt} | [`{pg['rel_path']}`]({pg['rel_path']}) | "
                f"**{int(pg['count']):,}건** | `{str(pg['first_ts'])[:10]}` ~ `{str(pg['last_ts'])[:10]}` | "
                f"{format_size(int(pg['size_bytes']))} |"
            )

    readme_lines.extend([
        "",
        "---",
        "",
        "## 🚀 3. Antigravity 월별 프롬프트 (GitHub 웹 즉시 열람)",
        "",
        "| 연-월 | 파트 | 파일 | 건수 | 기간 | 크기 |",
        "| :--- | :---: | :--- | ---: | :--- | ---: |",
    ])
    if not agy_pages:
        readme_lines.append("| `-` | `-` | _수록된 Antigravity 프롬프트 없음_ | 0건 | `-` | 0 B |")
    else:
        for pg in agy_pages:
            part_txt = f"{pg['part']}/{pg['total_parts']}" if int(pg["total_parts"]) > 1 else "단일"
            readme_lines.append(
                f"| `{pg['ym']}` | {part_txt} | [`{pg['rel_path']}`]({pg['rel_path']}) | "
                f"**{int(pg['count']):,}건** | `{str(pg['first_ts'])[:10]}` ~ `{str(pg['last_ts'])[:10]}` | "
                f"{format_size(int(pg['size_bytes']))} |"
            )

    if other_pages:
        readme_lines.extend([
            "",
            "---",
            "",
            "## 🧭 4. 보조 도구 (Codex · Cursor)",
            "",
            "| 연-월 | 파일 | 건수 | 크기 |",
            "| :--- | :--- | ---: | ---: |",
        ])
        for pg in other_pages:
            readme_lines.append(
                f"| `{pg['ym']}` | [`{pg['rel_path']}`]({pg['rel_path']}) | "
                f"**{int(pg['count']):,}건** | {format_size(int(pg['size_bytes']))} |"
            )

    readme_lines.extend([
        "",
        "---",
        "",
        "## 🛡️ 수집 · 중복 제거 · 공개 정화 원칙",
        "",
        "- **전문 우선 + Append-only 보존**: `history.jsonl` 축약본보다 원본 세션 트랜스크립트를 우선 스캔하고, 직전 JSONL Record를 승계 병합해 30일 TTL 삭제분도 영구 보존합니다.",
        "- **서브에이전트·시스템 노이즈 배제**: 서브에이전트 위임 로그(`subagents/agent-*.jsonl`), 중단 마커, 단순 제어어(`clear`/`exit` 등)는 제외하고 사람이 직접 입력한 프롬프트만 추출합니다.",
        "- **공개 안전 정화(Redaction)**: 로컬 원본 파일은 일절 수정하지 않으며, 공개 저장소 기록 시 개인키·API 시크릿·JWT·이메일·전화번호·사설 IP·로컬 계정명·제3자 실명을 자동 마스킹합니다.",
        "- **수동 갱신 명령**: `central-docs --git-snapshot --git-push`",
        "",
    ])

    readme_path = prompts_dir / "README.md"
    _write_text_atomic_if_changed(readme_path, "\n".join(readme_lines), ignore_timestamp_line=True)

    keep_prompt_files: set[Path] = {
        readme_path,
        data_dir / "claude-and-antigravity.jsonl",
        data_dir / "claude.jsonl",
        data_dir / "antigravity.jsonl",
        data_dir / "all-tools.jsonl",
    }
    for pg in claude_pages + agy_pages + other_pages:
        keep_prompt_files.add(prompts_dir / str(pg["rel_path"]).lstrip("./"))
    _prune_stale_tree(prompts_dir, keep_prompt_files)
    return readme_path


TRAJECTORY_MAX_TOOL_OUTPUT_CHARS: int = 1200  # L4 도구 실행 출력 요약 상한 (앞뒤 보존 + SHA-256)
TRAJECTORY_MAX_ARG_CHARS: int = 600           # L4 비명령 도구 호출 인자 요약 상한
READ_ONLY_BULK_TOOLS: set[str] = {
    "read_file",
    "Read",
    "view_file",
    "grep_search",
    "Grep",
    "find_by_name",
    "Glob",
}


def _summarize_tool_call_args(tool_name: str, args: object) -> str:
    """
    역할:
        L4 실행 궤적에 기록할 도구 호출 인자(`tool_calls[].args` / Claude `tool_use.input`)를
        명령어·경로 중심의 경량 요약 문자열로 정규화합니다.
        파일 전체 본문(`Content`, `Replacement`, `Target`)이 중복 저장되지 않도록 크기·줄 수 메타데이터로 치환합니다.
    """
    if not isinstance(args, dict):
        raw = str(args or "").strip()
        if len(raw) > TRAJECTORY_MAX_ARG_CHARS:
            return raw[:TRAJECTORY_MAX_ARG_CHARS] + f" ... ({len(raw):,} chars)"
        return raw

    if tool_name in {"run_command", "Bash"}:
        cmd = str(args.get("CommandLine") or args.get("command") or "").strip()
        summary = str(args.get("toolSummary") or args.get("description") or "").strip()
        bypass = bool(args.get("BypassSandbox", False))
        parts: list[str] = []
        if summary:
            parts.append(f"[{summary}]")
        if bypass:
            parts.append("(BypassSandbox=true)")
        if len(cmd) > 2000:
            cmd = cmd[:1900] + f"\n... [중략: 전체 {len(cmd):,} chars]"
        if cmd:
            parts.append(f"$ {cmd}")
        return "\n".join(parts) if parts else "(empty command)"

    if tool_name in {"write_file", "Write"}:
        path_s = str(args.get("Path") or args.get("file_path") or "")
        body = str(args.get("Content") or args.get("content") or "")
        body_bytes = len(body.encode("utf-8"))
        body_lines = body.count("\n") + (1 if body else 0)
        mode = "append" if args.get("Append") else ("overwrite" if args.get("Overwrite") else "create")
        return f"path={path_s} | mode={mode} | {body_bytes:,} B ({body_lines:,}줄)"

    if tool_name in {"edit_file", "Edit", "MultiEdit"}:
        path_s = str(args.get("Path") or args.get("file_path") or "")
        tgt = str(args.get("Target") or args.get("old_string") or "")
        rep = str(args.get("Replacement") or args.get("new_string") or "")
        return (
            f"path={path_s} | target={len(tgt.encode('utf-8')):,} B "
            f"-> replacement={len(rep.encode('utf-8')):,} B"
        )

    if tool_name in {"read_file", "Read", "view_file"}:
        path_s = str(args.get("Path") or args.get("file_path") or "")
        s_line = args.get("StartLine") or args.get("offset")
        e_line = args.get("EndLine") or args.get("limit")
        rng = f" (L{s_line}-{e_line})" if s_line is not None or e_line is not None else ""
        return f"path={path_s}{rng}"

    if tool_name in {"ask_question", "AskUserQuestion"}:
        qs = args.get("questions")
        if isinstance(qs, list) and qs:
            q_texts = [str(q.get("question") or "") for q in qs if isinstance(q, dict)]
            joined = " / ".join(t for t in q_texts if t)
            return joined[:TRAJECTORY_MAX_ARG_CHARS] if joined else "ask_question"

    if tool_name in {"invoke_subagent", "Task"}:
        tname = str(args.get("TypeName") or args.get("subagent_type") or "")
        role = str(args.get("Role") or args.get("description") or "")
        prm = str(args.get("Prompt") or args.get("prompt") or "").strip()
        if len(prm) > TRAJECTORY_MAX_ARG_CHARS:
            prm = prm[:TRAJECTORY_MAX_ARG_CHARS] + f" ... ({len(prm):,} chars)"
        return f"type={tname} | role={role}\n{prm}".strip()

    if tool_name in {"search_web", "WebSearch"}:
        q = str(args.get("query") or "")
        dom = str(args.get("domain") or "")
        return f"query={q}" + (f" | domain={dom}" if dom else "")

    compact = json.dumps(args, ensure_ascii=False)
    if len(compact) > TRAJECTORY_MAX_ARG_CHARS:
        return compact[:TRAJECTORY_MAX_ARG_CHARS] + f" ... ({len(compact):,} chars)"
    return compact


def _summarize_tool_output(tool_name: str, raw_text: str) -> str:
    """
    역할:
        L4 도구 실행 출력(`GENERIC`, `SYSTEM_MESSAGE`, `tool_result`)을 SHA-256 지문과 함께 경량화합니다.
        - `READ_ONLY_BULK_TOOLS`(파일 읽기/검색)는 원문 중복 대신 1줄 크기·해시 메타데이터만 기록합니다.
        - 실행 명령·검증 출력·사용자 응답은 `TRAJECTORY_MAX_TOOL_OUTPUT_CHARS` 이내면 전문, 초과 시 앞뒤 핵심 구간을 보존합니다.
    """
    text = _nfc(raw_text.strip())
    if not text:
        return ""
    raw_bytes = text.encode("utf-8", errors="replace")
    byte_len = len(raw_bytes)
    line_cnt = text.count("\n") + 1
    digest = hashlib.sha256(raw_bytes).hexdigest()[:12]

    is_bulk_read_dump = (
        tool_name in READ_ONLY_BULK_TOOLS
        or ("\nShowing lines " in text[:260] and " of " in text[:260])
        or text.startswith("Showing lines ")
    )
    if is_bulk_read_dump:
        lbl = tool_name if tool_name in READ_ONLY_BULK_TOOLS else "read_file"
        return f"[{lbl} 본문 생략: {byte_len:,} B / {line_cnt:,}줄 | sha256:{digest}]"

    if len(text) <= TRAJECTORY_MAX_TOOL_OUTPUT_CHARS:
        return text

    head_len = int(TRAJECTORY_MAX_TOOL_OUTPUT_CHARS * 0.58)
    tail_len = max(120, TRAJECTORY_MAX_TOOL_OUTPUT_CHARS - head_len - 80)
    omitted = len(text) - head_len - tail_len
    return (
        f"{text[:head_len]}\n"
        f"... [중략 {omitted:,} chars | 전체 {byte_len:,} B / {line_cnt:,}줄 | sha256:{digest}] ...\n"
        f"{text[-tail_len:]}"
    )


def load_existing_trajectory_events(data_dir: Path) -> dict[str, list[TrajectoryEvent]]:
    """
    역할:
        이전 수집에서 기록된 `trajectories/data/*.jsonl`을 미리 로드해
        원본 트랜스크립트가 삭제(TTL 만료·클린업)되더라도 과거 세션 실행 궤적을 영구 보존(Append-only)합니다.
    """
    sessions: dict[str, list[TrajectoryEvent]] = {}
    if not data_dir.is_dir():
        return sessions
    for jf in sorted(data_dir.glob("*.jsonl")):
        if not jf.is_file():
            continue
        events: list[TrajectoryEvent] = []
        try:
            with jf.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                        obj = json.loads(line)
                        sid = str(obj.get("session_id") or jf.stem)
                        content = str(obj.get("content") or "")
                        role = str(obj.get("role") or "")
                        if not role or not content:
                            continue
                        events.append(
                            TrajectoryEvent(
                                session_id=sid,
                                step_index=int(obj.get("step_index") or 0),
                                timestamp_iso=str(obj.get("timestamp_iso") or "unknown"),
                                sort_ts=float(obj.get("sort_ts") or 0.0),
                                tool=str(obj.get("tool") or "Unknown"),
                                project=str(obj.get("project") or "unknown"),
                                role=role,
                                tool_name=str(obj.get("tool_name") or ""),
                                content=content,
                                source_path=str(obj.get("source_path") or str(jf)),
                            )
                        )
        except OSError:
            continue
        if events:
            sid_key = events[0].session_id
            sessions[sid_key] = events
    return sessions


def extract_all_trajectory_events(
    existing_sessions: dict[str, list[TrajectoryEvent]] | None = None,
) -> dict[str, list[TrajectoryEvent]]:
    """
    역할:
        Antigravity CLI/IDE 주 세션(`brain/<conv-id>/.system_generated/logs/transcript_full.jsonl`)과
        Claude Code 주 세션(`~/.claude/projects/**/*.jsonl`)에서 사용자 입력, 에이전트 최종 응답·생성 프롬프트 전문,
        그리고 도구 호출·실행 결과(L4 Execution Trace)를 전수 추출하고 직전 아카이브와 Append-only 병합합니다.
        서브에이전트 전용 세션·차단 경로(`is_secret_or_blocked`)·임시 `/tmp` 워크스페이스는 제외합니다.
    """
    sessions: dict[str, list[TrajectoryEvent]] = {}

    # 1) Antigravity CLI & IDE 주 세션 추출
    if GEMINI_HOME.exists():
        ws_re = re.compile(r"(?:Active Workspaces:\s*\n-\s*|Command Working Directory:\s*)(\S+)")
        for agy_name, tool_label in (("antigravity-cli", "Antigravity CLI"), ("antigravity", "Antigravity IDE")):
            agy_dir = GEMINI_HOME / agy_name
            if not agy_dir.is_dir():
                continue

            conv_workspace_map: dict[str, str] = {}
            hist_f = agy_dir / "history.jsonl"
            if hist_f.is_file() and not is_secret_or_blocked(hist_f):
                with contextlib.suppress(OSError), hist_f.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                            obj = json.loads(line)
                            cid = str(obj.get("conversationId") or "")
                            ws_val = str(obj.get("workspace") or "")
                            if cid:
                                conv_workspace_map[cid] = ws_val or conv_workspace_map.get(cid, "")

            brain_dir = agy_dir / "brain"
            if not brain_dir.is_dir():
                continue

            try:
                conv_dirs = sorted(brain_dir.iterdir(), key=lambda x: (_nfc(str(x)), str(x)))
            except OSError:
                conv_dirs = []
            for conv_dir in conv_dirs:
                if not conv_dir.is_dir() or conv_dir.name.startswith("."):
                    continue
                logs_dir = conv_dir / ".system_generated" / "logs"
                trans_file = logs_dir / "transcript_full.jsonl"
                if not trans_file.is_file():
                    trans_file = logs_dir / "transcript.jsonl"
                if not trans_file.is_file() or is_secret_or_blocked(trans_file):
                    continue

                conv_id = conv_dir.name
                try:
                    mtime = trans_file.stat().st_mtime
                except OSError:
                    continue
                conv_proj = conv_workspace_map.get(conv_id, "")
                is_primary = conv_id in conv_workspace_map
                saw_explicit_user = False
                is_subagent = False
                pending_tools: list[str] = []
                raw_events: list[TrajectoryEvent] = []
                seq = 0

                try:
                    with trans_file.open("r", encoding="utf-8", errors="replace") as f:
                        for line_idx, line in enumerate(f):
                            if not line.strip():
                                continue
                            with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                                obj = json.loads(line)
                                etype = str(obj.get("type") or "")
                                src = str(obj.get("source") or "")
                                raw_content = str(obj.get("content") or "")
                                if not conv_proj and ("Active Workspaces:" in raw_content or "Command Working Directory:" in raw_content):
                                    m_ws = ws_re.search(raw_content)
                                    if m_ws:
                                        conv_proj = m_ws.group(1)

                                if line_idx == 0 and etype == "USER_INPUT":
                                    if src == "USER_EXPLICIT" and "<USER_REQUEST>" in raw_content:
                                        saw_explicit_user = True
                                    elif not is_primary:
                                        is_subagent = True
                                        break

                                ts_iso, sort_ts = _parse_timestamp(obj.get("created_at"), mtime)
                                step_i = int(obj.get("step_index") if obj.get("step_index") is not None else seq)

                                if etype == "CHECKPOINT":
                                    pending_tools.clear()
                                    continue

                                if etype == "USER_INPUT":
                                    pending_tools.clear()
                                    if "<CONTEXT_SUMMARY>" in raw_content and "<USER_REQUEST>" not in raw_content:
                                        continue
                                    if src == "USER_EXPLICIT":
                                        saw_explicit_user = True
                                    m_req = USER_REQUEST_RE.search(raw_content)
                                    text = _nfc((m_req.group(1) if m_req else raw_content).strip())
                                    if not text or text.startswith(INTERNAL_MESSAGE_PREFIXES):
                                        continue
                                    raw_events.append(
                                        TrajectoryEvent(
                                            session_id=conv_id,
                                            step_index=step_i,
                                            timestamp_iso=ts_iso,
                                            sort_ts=sort_ts,
                                            tool=tool_label,
                                            project=conv_proj,
                                            role="user",
                                            tool_name="",
                                            content=text,
                                            source_path=str(trans_file),
                                        )
                                    )
                                    seq += 1

                                elif etype == "PLANNER_RESPONSE":
                                    resp_txt = _nfc(raw_content.strip())
                                    if resp_txt:
                                        raw_events.append(
                                            TrajectoryEvent(
                                                session_id=conv_id,
                                                step_index=step_i,
                                                timestamp_iso=ts_iso,
                                                sort_ts=sort_ts,
                                                tool=tool_label,
                                                project=conv_proj,
                                                role="assistant",
                                                tool_name="",
                                                content=resp_txt,
                                                source_path=str(trans_file),
                                            )
                                        )
                                        seq += 1
                                    for tc in obj.get("tool_calls") or []:
                                        if not isinstance(tc, dict):
                                            continue
                                        tname = str(tc.get("name") or "tool")
                                        pending_tools.append(tname)
                                        arg_summary = _summarize_tool_call_args(tname, tc.get("args"))
                                        raw_events.append(
                                            TrajectoryEvent(
                                                session_id=conv_id,
                                                step_index=step_i,
                                                timestamp_iso=ts_iso,
                                                sort_ts=sort_ts,
                                                tool=tool_label,
                                                project=conv_proj,
                                                role="tool_call",
                                                tool_name=tname,
                                                content=arg_summary,
                                                source_path=str(trans_file),
                                            )
                                        )
                                        seq += 1

                                elif etype in {"GENERIC", "SYSTEM_MESSAGE", "ERROR_MESSAGE"}:
                                    if "<CONTEXT_SUMMARY>" in raw_content:
                                        continue
                                    if etype == "GENERIC":
                                        tname = pending_tools.pop(0) if pending_tools else "tool"
                                    elif etype == "SYSTEM_MESSAGE":
                                        tname = "background_task"
                                    else:
                                        tname = "error"
                                    out_txt = _summarize_tool_output(tname, raw_content)
                                    if not out_txt:
                                        continue
                                    raw_events.append(
                                        TrajectoryEvent(
                                            session_id=conv_id,
                                            step_index=step_i,
                                            timestamp_iso=ts_iso,
                                            sort_ts=sort_ts,
                                            tool=tool_label,
                                            project=conv_proj,
                                            role="tool_result",
                                            tool_name=tname,
                                            content=out_txt,
                                            source_path=str(trans_file),
                                        )
                                    )
                                    seq += 1
                except OSError:
                    continue

                if is_subagent or (not is_primary and not saw_explicit_user) or not raw_events:
                    continue
                norm_proj = _normalize_project_label(conv_proj or f"~/.gemini/{agy_name}/brain/{conv_id[:8]}")
                if norm_proj.startswith(("/private/tmp/", "/tmp/")):
                    continue
                for ev in raw_events:
                    ev.project = norm_proj
                sessions[conv_id] = raw_events

    # 2) Claude Code 주 세션 추출 (~/.claude/projects/**/*.jsonl, 서브에이전트 제외)
    claude_projects_dir = CLAUDE_HOME / "projects"
    if claude_projects_dir.is_dir():
        for jf in sorted(claude_projects_dir.rglob("*.jsonl"), key=lambda x: (_nfc(str(x)), str(x))):
            if (
                not jf.is_file()
                or "subagents" in jf.parts
                or jf.name.startswith("agent-")
                or is_secret_or_blocked(jf)
            ):
                continue
            try:
                mtime = jf.stat().st_mtime
            except OSError:
                continue
            sess_id = jf.stem
            last_cwd = "global-claude"
            tool_id_map: dict[str, str] = {}
            c_events: list[TrajectoryEvent] = []
            seq = 0

            try:
                with jf.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                            obj = json.loads(line)
                            if obj.get("cwd"):
                                last_cwd = str(obj["cwd"])
                            if obj.get("sessionId"):
                                sess_id = str(obj["sessionId"])
                            etype = str(obj.get("type") or "")
                            ts_iso, sort_ts = _parse_timestamp(obj.get("timestamp"), mtime)
                            msg = obj.get("message")
                            if not isinstance(msg, dict):
                                continue
                            content = msg.get("content")

                            if etype == "user" and not obj.get("isMeta"):
                                utxt = _nfc(_extract_user_text_from_claude_message(msg).strip())
                                if utxt and not utxt.startswith(INTERNAL_MESSAGE_PREFIXES) and utxt not in SYSTEM_INTERRUPT_MARKERS:
                                    c_events.append(
                                        TrajectoryEvent(
                                            session_id=sess_id,
                                            step_index=seq,
                                            timestamp_iso=ts_iso,
                                            sort_ts=sort_ts,
                                            tool="Claude Code",
                                            project=last_cwd,
                                            role="user",
                                            tool_name="",
                                            content=utxt,
                                            source_path=str(jf),
                                        )
                                    )
                                    seq += 1
                                if isinstance(content, list):
                                    for blk in content:
                                        if not isinstance(blk, dict) or blk.get("type") != "tool_result":
                                            continue
                                        tid = str(blk.get("tool_use_id") or "")
                                        tname = tool_id_map.get(tid, "tool")
                                        raw_res = blk.get("content")
                                        if isinstance(raw_res, list):
                                            res_str = "\n".join(
                                                str(x.get("text") or "") for x in raw_res if isinstance(x, dict)
                                            )
                                        else:
                                            res_str = str(raw_res or "")
                                        out_txt = _summarize_tool_output(tname, res_str)
                                        if out_txt:
                                            c_events.append(
                                                TrajectoryEvent(
                                                    session_id=sess_id,
                                                    step_index=seq,
                                                    timestamp_iso=ts_iso,
                                                    sort_ts=sort_ts,
                                                    tool="Claude Code",
                                                    project=last_cwd,
                                                    role="tool_result",
                                                    tool_name=tname,
                                                    content=out_txt,
                                                    source_path=str(jf),
                                                )
                                            )
                                            seq += 1

                            elif etype == "assistant" and isinstance(content, list):
                                text_parts: list[str] = []
                                tool_blocks: list[dict[str, object]] = []
                                for blk in content:
                                    if not isinstance(blk, dict):
                                        continue
                                    btype = blk.get("type")
                                    if btype == "text":
                                        bt = str(blk.get("text") or "").strip()
                                        if bt:
                                            text_parts.append(bt)
                                    elif btype == "tool_use":
                                        tool_blocks.append(blk)

                                if text_parts:
                                    c_events.append(
                                        TrajectoryEvent(
                                            session_id=sess_id,
                                            step_index=seq,
                                            timestamp_iso=ts_iso,
                                            sort_ts=sort_ts,
                                            tool="Claude Code",
                                            project=last_cwd,
                                            role="assistant",
                                            tool_name="",
                                            content=_nfc("\n\n".join(text_parts)),
                                            source_path=str(jf),
                                        )
                                    )
                                    seq += 1

                                for tb in tool_blocks:
                                    tname = str(tb.get("name") or "tool")
                                    tid = str(tb.get("id") or "")
                                    if tid:
                                        tool_id_map[tid] = tname
                                    c_events.append(
                                        TrajectoryEvent(
                                            session_id=sess_id,
                                            step_index=seq,
                                            timestamp_iso=ts_iso,
                                            sort_ts=sort_ts,
                                            tool="Claude Code",
                                            project=last_cwd,
                                            role="tool_call",
                                            tool_name=tname,
                                            content=_summarize_tool_call_args(tname, tb.get("input")),
                                            source_path=str(jf),
                                        )
                                    )
                                    seq += 1
            except OSError:
                continue

            if not c_events:
                continue
            norm_proj = _normalize_project_label(last_cwd)
            if norm_proj.startswith(("/private/tmp/", "/tmp/")):
                continue
            for ev in c_events:
                ev.project = norm_proj
            sessions[sess_id] = c_events

    # 3) 직전 아카이브(Append-only) 병합: 원본이 삭제되거나 단축돼도 과거 세션 실행 궤적 보존
    if existing_sessions:
        for sid, old_evs in existing_sessions.items():
            if not old_evs:
                continue
            if sid not in sessions:
                sessions[sid] = old_evs
            elif len(old_evs) > len(sessions[sid]):
                merged: dict[tuple[int, str, str, str, str], TrajectoryEvent] = {}
                for ev in old_evs:
                    merged[(ev.step_index, ev.role, ev.tool_name, ev.timestamp_iso, ev.content)] = ev
                for ev in sessions[sid]:
                    merged[(ev.step_index, ev.role, ev.tool_name, ev.timestamp_iso, ev.content)] = ev
                sessions[sid] = sorted(merged.values(), key=lambda e: (e.sort_ts, e.step_index, e.role, e.tool_name))

    return sessions


def write_session_trajectory_archives(
    target_dir: Path,
    sessions: dict[str, list[TrajectoryEvent]],
    known_repos: set[str],
    max_md_bytes: int = SHOWCASE_MAX_MD_BYTES,
) -> tuple[Path, dict[str, list[dict[str, object]]]]:
    """
    역할:
        추출·정화된 세션별 L4 실행 궤적(`TrajectoryEvent`)을 `~/central-docs/trajectories/` 아래에
        - `trajectories/data/<session_id>.jsonl` (기계 검색·Append-only 승계용 정형 JSONL)
        - `trajectories/sessions/<tool_slug>/<YYYY-MM-DD>_<sid8>[-partN].md` (380 KB 이하 분할 마크다운)
        - `trajectories/README.md` (전체 세션 마스터 색인, GitHub 상대 경로 링크 전용)
        형태로 기록하고, 저장소 버킷별 세션 메타데이터 맵(`sessions_by_repo`)을 반환합니다.
    """
    traj_dir = target_dir / "trajectories"
    data_dir = traj_dir / "data"
    sessions_root = traj_dir / "sessions"
    data_dir.mkdir(parents=True, exist_ok=True)
    sessions_root.mkdir(parents=True, exist_ok=True)

    header_reserve = 2400
    max_body_bytes = max(4096, max_md_bytes - header_reserve)
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    session_metas: list[dict[str, object]] = []
    sessions_by_repo: dict[str, list[dict[str, object]]] = {}
    keep_traj_files: set[Path] = set()
    used_jsonl_names: set[str] = set()
    used_session_stems: set[tuple[str, str]] = set()

    for sid, evs in sorted(
        sessions.items(),
        key=lambda kv: (kv[1][-1].sort_ts if kv[1] else 0.0, kv[0]),
        reverse=True,
    ):
        if not evs:
            continue
        safe_sid = re.sub(r"[^A-Za-z0-9_.-]+", "_", sid).strip("._")[:64] or "session"
        tool_name = evs[0].tool
        tool_slug = "claude" if tool_name == "Claude Code" else "antigravity"
        proj = evs[0].project
        bucket = _resolve_repo_bucket(proj, evs[0].source_path, known_repos)
        first_ts = evs[0].timestamp_iso
        last_ts = evs[-1].timestamp_iso
        date_prefix = first_ts[:10] if len(first_ts) >= 10 and first_ts[4] == "-" else "unknown"
        short_sid = safe_sid[:8]

        # 1) 세션별 정형 JSONL 기록
        jsonl_name = f"{safe_sid}.jsonl"
        if jsonl_name in used_jsonl_names:
            sid_hash = hashlib.sha1(sid.encode("utf-8")).hexdigest()[:6]
            jsonl_name = f"{safe_sid[:57]}_{sid_hash}.jsonl"
        used_jsonl_names.add(jsonl_name)
        jsonl_path = data_dir / jsonl_name
        jsonl_body = "".join(json.dumps(asdict(ev), ensure_ascii=False) + "\n" for ev in evs)
        _write_text_atomic_if_changed(jsonl_path, jsonl_body)
        keep_traj_files.add(jsonl_path)
        jsonl_size = jsonl_path.stat().st_size

        # 2) 대화 턴·에이전트 응답·접이식 도구 실행 블록 조립
        blocks: list[tuple[str, int, str]] = []  # (block_md, bytes, ts)
        turn_no = 0
        idx = 0
        n_evs = len(evs)
        while idx < n_evs:
            ev = evs[idx]
            if ev.role == "user":
                turn_no += 1
                b_lines = [
                    f"## 👤 Turn {turn_no} · `{ev.timestamp_iso}` — 사용자 입력",
                    "",
                    *_wrap_markdown_code_block(ev.content, "text"),
                    "",
                ]
                b_str = "\n".join(b_lines)
                blocks.append((b_str, len(b_str.encode("utf-8")), ev.timestamp_iso))
                idx += 1
            elif ev.role == "assistant":
                b_lines = [
                    f"### 🤖 에이전트 응답 · 생성 프롬프트 (`{ev.timestamp_iso}`)",
                    "",
                    ev.content,
                    "",
                ]
                b_str = "\n".join(b_lines)
                blocks.append((b_str, len(b_str.encode("utf-8")), ev.timestamp_iso))
                idx += 1
            else:
                # 연속된 tool_call / tool_result를 하나의 접이식 실행 블록으로 묶음
                exec_group: list[TrajectoryEvent] = []
                while idx < n_evs and evs[idx].role in {"tool_call", "tool_result"}:
                    exec_group.append(evs[idx])
                    idx += 1
                tool_counts: dict[str, int] = {}
                for ge in exec_group:
                    if ge.role == "tool_call":
                        tool_counts[ge.tool_name] = tool_counts.get(ge.tool_name, 0) + 1
                if tool_counts:
                    summary_tags = ", ".join(
                        f"`{k}`×{v}" for k, v in sorted(tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
                    )
                else:
                    summary_tags = f"결과 {len(exec_group)}건"
                b_lines = [
                    f"<details><summary>⚙️ 실행 기록 ({len(exec_group)}건: {summary_tags})</summary>",
                    "",
                ]
                for ge in exec_group:
                    icon = "▶" if ge.role == "tool_call" else "↳"
                    role_lbl = "CALL" if ge.role == "tool_call" else "RESULT"
                    b_lines.extend([
                        f"#### {icon} `{role_lbl}` · `{ge.tool_name}` (`{ge.timestamp_iso}` · step `{ge.step_index}`)",
                        "",
                        *_wrap_markdown_code_block(ge.content, "text"),
                        "",
                    ])
                b_lines.extend(["</details>", ""])
                b_str = "\n".join(b_lines)
                blocks.append((b_str, len(b_str.encode("utf-8")), exec_group[0].timestamp_iso))

        # 3) max_md_bytes 기준 파트 자동 분할 기록
        chunks: list[list[tuple[str, int, str]]] = []
        cur_chunk: list[tuple[str, int, str]] = []
        cur_bytes = 0
        for blk in blocks:
            if cur_chunk and cur_bytes + blk[1] > max_body_bytes:
                chunks.append(cur_chunk)
                cur_chunk = [blk]
                cur_bytes = blk[1]
            else:
                cur_chunk.append(blk)
                cur_bytes += blk[1]
        if cur_chunk:
            chunks.append(cur_chunk)

        tool_out_dir = sessions_root / tool_slug
        tool_out_dir.mkdir(parents=True, exist_ok=True)
        total_parts = len(chunks)
        base_stem = f"{date_prefix}_{short_sid}"
        if (tool_slug, base_stem) in used_session_stems:
            sid_hash = hashlib.sha1(sid.encode("utf-8")).hexdigest()[:6]
            base_stem = f"{date_prefix}_{short_sid}_{sid_hash}"
        used_session_stems.add((tool_slug, base_stem))
        filenames = [
            f"{base_stem}.md" if total_parts == 1 else f"{base_stem}-part{p_idx}.md"
            for p_idx in range(1, total_parts + 1)
        ]

        user_cnt = sum(1 for e in evs if e.role == "user")
        asst_cnt = sum(1 for e in evs if e.role == "assistant")
        call_cnt = sum(1 for e in evs if e.role == "tool_call")
        res_cnt = sum(1 for e in evs if e.role == "tool_result")
        md_total_bytes = 0

        for p_idx, chunk in enumerate(chunks, start=1):
            fname = filenames[p_idx - 1]
            out_path = tool_out_dir / fname
            nav_parts = ["[← 전체 실행 궤적 목차](../../README.md)"]
            if total_parts > 1:
                if p_idx > 1:
                    nav_parts.append(f"[← 이전 파트](./{filenames[p_idx - 2]})")
                nav_parts.append(f"**Part {p_idx}/{total_parts}**")
                if p_idx < total_parts:
                    nav_parts.append(f"[다음 파트 →](./{filenames[p_idx]})")
            nav_bar = " · ".join(nav_parts)
            part_suffix = f" (Part {p_idx}/{total_parts})" if total_parts > 1 else ""
            lines: list[str] = [
                f"# 🔎 {tool_name} 세션 실행 궤적 — `{short_sid}`{part_suffix}",
                "",
                nav_bar,
                "",
                f"- **세션 ID**: `{sid}` | **도구**: `{tool_name}` | **저장소 버킷**: `{bucket}` (`{proj}`)",
                f"- **기간**: `{first_ts}` ~ `{last_ts}`",
                f"- **구성**: 사용자 입력 **{user_cnt:,}건** · 에이전트 응답/생성 프롬프트 **{asst_cnt:,}건** · 도구 호출 **{call_cnt:,}회** · 실행 결과 **{res_cnt:,}건**",
                f"- **정형 Raw JSONL**: [`data/{jsonl_name}`](../../data/{jsonl_name}) ({format_size(jsonl_size)})",
                "",
                "---",
                "",
            ]
            for b_str, _, _ in chunk:
                lines.append(b_str)
            lines.extend(["---", "", nav_bar, ""])
            _write_text_atomic_if_changed(out_path, "\n".join(lines))
            keep_traj_files.add(out_path)
            md_total_bytes += out_path.stat().st_size

        meta: dict[str, object] = {
            "session_id": sid,
            "short_id": short_sid,
            "tool": tool_name,
            "tool_slug": tool_slug,
            "project": proj,
            "bucket": bucket,
            "first_ts": first_ts,
            "last_ts": last_ts,
            "user_cnt": user_cnt,
            "assistant_cnt": asst_cnt,
            "tool_call_cnt": call_cnt,
            "tool_result_cnt": res_cnt,
            "total_events": len(evs),
            "parts": total_parts,
            "first_md_rel": f"./sessions/{tool_slug}/{filenames[0]}",
            "jsonl_rel": f"./data/{jsonl_name}",
            "jsonl_size": jsonl_size,
            "md_size": md_total_bytes,
        }
        session_metas.append(meta)
        sessions_by_repo.setdefault(bucket, []).append(meta)

    total_events = sum(int(m["total_events"]) for m in session_metas)
    total_asst = sum(int(m["assistant_cnt"]) for m in session_metas)
    total_calls = sum(int(m["tool_call_cnt"]) for m in session_metas)
    agy_cnt = sum(1 for m in session_metas if m["tool_slug"] == "antigravity")
    claude_cnt = sum(1 for m in session_metas if m["tool_slug"] == "claude")

    readme_lines: list[str] = [
        "# 🔎 L4 AI 세션 실행 궤적 아카이브 (`trajectories/`)",
        "",
        "Antigravity 및 Claude Code 주 세션의 **사용자 입력 · 에이전트가 출력한 프롬프트/응답 전문 · 도구 호출 및 실행 결과**를",
        "시간순으로 영구 보존(Append-only)하고 공개 안전 정화(Redaction)하여 제공하는 `L4 · Execution Trace` 아카이브입니다.",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **총 보존 세션 수**: **{len(session_metas):,}개** (Antigravity: `{agy_cnt}개` / Claude Code: `{claude_cnt}개`)",
        f"- **총 기록 스텝**: **{total_events:,}건** (에이전트 응답·생성 프롬프트 `{total_asst:,}건` / 도구 호출 `{total_calls:,}회`)",
        "- **상위 아카이브**: [`central-docs` 루트](../README.md) · [`PROMPT_HIERARCHY.md`](../PROMPT_HIERARCHY.md) · [`prompts/README.md`](../prompts/README.md)",
        "",
        "---",
        "",
        "## 📋 전체 세션 목록 (최신 활동순)",
        "",
        "| 최근 시각 | 도구 | 저장소 버킷 | 세션 ID | 사용자 | 응답·프롬프트 | 도구 호출 | 대본 (400KB 분할) | JSONL |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
    ]
    if not session_metas:
        readme_lines.append("| `-` | `-` | `-` | _수집된 세션 궤적 없음_ | 0 | 0 | 0 | `-` | `-` |")
    else:
        for m in session_metas:
            part_lbl = f"Part 1/{m['parts']}" if int(m["parts"]) > 1 else "단일"
            readme_lines.append(
                f"| `{str(m['last_ts'])[:16]}` | `{m['tool']}` | `{_escape_md_table(str(m['bucket']))}` | "
                f"`{m['short_id']}` | {int(m['user_cnt']):,} | **{int(m['assistant_cnt']):,}** | "
                f"{int(m['tool_call_cnt']):,} | [열기 ({part_lbl})]({m['first_md_rel']}) | "
                f"[JSONL]({m['jsonl_rel']}) ({format_size(int(m['jsonl_size']))}) |"
            )

    readme_lines.extend([
        "",
        "---",
        "",
        "## 🛡️ 보존 · 경량화 · 공개 정화 원칙",
        "",
        "- **응답·생성 프롬프트 전문 무손실**: 사용자 입력(`user`)과 에이전트 출력(`assistant`, 생성 프롬프트·판정·리포트 포함)은 절단 없이 전문 보존합니다.",
        "- **도구 실행 경량화 + 무결성 지문**: 실행 명령(`run_command`/`Bash`)과 검증 결과는 앞뒤 핵심 구간 + 원본 SHA-256 지문으로 보존하고, 단순 대용량 파일 읽기(`read_file` 등)는 크기·줄 수·해시 1줄 요약으로 압축해 Git 비대화를 방지합니다.",
        "- **Append-only + 공개 정화**: 원본 로그가 삭제돼도 직전 `trajectories/data/*.jsonl`을 승계하며, 모든 본문은 시크릿·PII·로컬 계정명 정화 필터를 거칩니다.",
        "- **통합 검색**: `central-docs -f \"<검색어>\"` 실행 시 파일명·사용자 프롬프트뿐 아니라 에이전트 응답·생성 프롬프트·실행 명령까지 동시에 검색됩니다.",
        "",
    ])

    readme_path = traj_dir / "README.md"
    _write_text_atomic_if_changed(readme_path, "\n".join(readme_lines), ignore_timestamp_line=True)
    keep_traj_files.add(readme_path)
    _prune_stale_tree(traj_dir, keep_traj_files)
    return readme_path, sessions_by_repo


def _resolve_repo_bucket(project: str, display_rel_path: str, known_repos: set[str]) -> str:
    """
    역할:
        수집 항목(`CollectedItem`) 또는 프롬프트(`PromptRecord`)의 프로젝트/경로 문자열을
        `by-repo/<저장소>` 하위의 표준 저장소 버킷 경로로 정규화·귀속합니다.
    """
    norm_proj = _nfc(project).strip()
    if norm_proj in known_repos:
        return norm_proj

    # ~/githubs/... 또는 ~/github-gardenning 형태 처리
    for prefix in ("~/githubs/", "/Users/" + Path.home().name + "/githubs/"):
        if norm_proj.startswith(prefix):
            sub = norm_proj[len(prefix):].strip("/")
            parts = [p for p in sub.split("/") if p]
            if len(parts) >= 3 and parts[0] == "coralstay-software-factory" and parts[1] == "components":
                cand = f"{parts[0]}/{parts[2]}"
                if cand in known_repos:
                    return cand
            for depth in range(min(3, len(parts)), 0, -1):
                cand = "/".join(parts[:depth])
                if cand in known_repos:
                    return cand
            if parts and parts[0] in LEGACY_PROJECT_ALIASES:
                return LEGACY_PROJECT_ALIASES[parts[0]]

    if norm_proj == "~/github-gardenning" or norm_proj.startswith("~/github-gardenning/"):
        return "github-gardenning"

    # Claude 프로젝트 메모리 (~/.claude/projects/<encoded-dir>/memory/...) 귀속
    rel_norm = _nfc(display_rel_path)
    if "/projects/" in rel_norm and "/memory/" in rel_norm:
        seg = rel_norm.split("/projects/", 1)[1].split("/memory/", 1)[0]
        # known_repos를 긴 경로 우선으로 대조 (하이픈 치환 비교)
        seg_l = seg.lower()
        for repo in sorted(known_repos, key=len, reverse=True):
            repo_token = repo.replace("/", "-").replace("_", "-").lower()
            comp_token = repo.replace("/", "-components-").replace("_", "-").lower()
            if seg_l.endswith(("-" + repo_token, "-" + comp_token)) or seg_l == repo_token:
                return repo
        for alias, target_repo in sorted(LEGACY_PROJECT_ALIASES.items(), key=lambda kv: len(kv[0]), reverse=True):
            alias_tok = alias.replace("_", "-").lower()
            if seg_l.endswith("-" + alias_tok) or seg_l == alias_tok:
                return target_repo

    # 직접 별칭 일치 (예: ~/EasyEnv, ~/langtoolchain)
    tail = norm_proj.rstrip("/").rsplit("/", 1)[-1]
    if tail in LEGACY_PROJECT_ALIASES:
        return LEGACY_PROJECT_ALIASES[tail]

    return "_global"



def classify_hierarchy_layer(category: str, subcategory: str, display_rel_path: str = "") -> str:
    """
    역할:
        수집 항목의 관점(category)·세부분류(subcategory)를 L0~L4 프롬프트·컨텍스트 계층 코드로 매핑합니다.
    """
    l0_subcats = {
        "antigravity-global-rule", "antigravity-config", "antigravity-settings",
        "global-claude-doc", "global-claude-config",
        "agent-rule", "cursor-project-rule", "security-policy", "ci-workflow",
        "repo-governance", "slo-spec", "hook-config-watch", "collector-script", "ops-config",
    }
    l1_subcats = {
        "backlog-decision", "decision-index", "architecture-decision", "adr",
        "lesson-learned", "claude-project-memory", "codex-memory-goal",
        "agent-doc", "agent-config", "claude-setting", "agent-customization",
        "legacy-project-claude-doc", "claude-chub-doc", "workspace-manifest",
    }
    l2_subcats = {
        "global-cursor-agent",
    }
    l4_subcats = {
        "dead-end-registry", "bounty-board", "hook-nerf-receipts", "dead-rules-audit",
        "daily-standup-log", "session-recap-archive", "codex-session-index",
        "hook-pipeline-log", "context-hogs-log", "git-commit-log",
    }
    if subcategory in l0_subcats:
        return "L0-system-policy"
    if subcategory in l4_subcats:
        return "L4-execution-trace"
    if category == "skill" or subcategory in l2_subcats:
        return "L2-skills-tools"
    if subcategory in l1_subcats or category == "design":
        return "L1-repo-context"
    if category == "prompt" or subcategory in {
        "claude-plan", "antigravity-brain-artifact", "antigravity-brain-meta",
        "backlog-task", "backlog-draft", "backlog-milestone", "backlog-index", "backlog-config",
    }:
        return "L3-intent-prompts"
    if "rules" in _nfc(display_rel_path).lower():
        return "L0-system-policy"
    return "L4-execution-trace"


def extract_git_commit_logs(workspace_root: Path) -> dict[str, list[dict[str, str]]]:  # ---- 16
    """
    역할:
        워크스페이스(및 기본 모드 시 형제 `github-gardenning`) 하위의 모든 독립 Git 저장소에서
        수동·AI 커밋 이력(해시·일시·작성자·서명 상태·서명자·제목·트레일러)을 읽기 전용으로 추출합니다.
    """
    git_bin = shutil.which("git")
    if not git_bin:
        return {}

    roots_to_scan: list[tuple[Path, str | None]] = [(workspace_root, None)]
    if workspace_root.resolve() == DEFAULT_WORKSPACE_DIR.resolve():
        sibling_ws = workspace_root.parent / "github-gardenning"
        if sibling_ws.is_dir():
            roots_to_scan.append((sibling_ws, "github-gardenning"))

    repo_dirs: list[tuple[Path, str]] = []
    for scan_root, prefix_override in roots_to_scan:
        for root_dir, dirnames, _ in os.walk(scan_root):
            rpath = Path(root_dir)
            has_git = ".git" in dirnames or (rpath / ".git").exists()
            if has_git:
                if prefix_override:
                    bucket = prefix_override
                else:
                    try:
                        rel = rpath.relative_to(scan_root)
                        parts = [_nfc(p) for p in rel.parts]
                        if not parts:
                            bucket = _nfc(scan_root.name)
                        elif len(parts) >= 3 and parts[0] == "coralstay-software-factory" and parts[1] == "components":
                            bucket = f"{parts[0]}/{parts[2]}"
                        elif len(parts) >= 2 and parts[0] in {"freeride", "toy-project", "dev-tools"}:
                            bucket = f"{parts[0]}/{parts[1]}"
                        else:
                            bucket = "/".join(parts)
                    except ValueError:
                        bucket = _nfc(rpath.name)
                repo_dirs.append((rpath, bucket))

            dirnames[:] = sorted(
                [
                    d for d in dirnames
                    if d not in EXCLUDED_DIR_NAMES
                    and d not in EXTERNAL_NOISE_DIRS
                    and d != "worktrees"
                    and not d.endswith("-wt")
                    and not d.startswith("cmake-build-")
                    and not d.lower().endswith(".bak")
                    and ".bak." not in d.lower()
                ],
                key=lambda s: (_nfc(s), s),
            )

    commits_by_repo: dict[str, list[dict[str, str]]] = {}
    fmt = "%x1e%h%x1f%ad%x1f%an%x1f%G?%x1f%GS%x1f%s%x1f%(trailers:only,unfold,separator= | )"
    for repo_path, bucket in sorted(repo_dirs, key=lambda x: (_nfc(x[1]), _nfc(str(x[0])))):
        try:
            res = subprocess.run(
                [git_bin, "-C", str(repo_path), "log", "--date=format:%Y-%m-%d %H:%M", f"--format={fmt}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            res = None
        if res is None or res.returncode != 0 or not res.stdout.strip():
            continue

        entries: list[dict[str, str]] = []
        for raw_rec in res.stdout.split("\x1e"):
            raw_rec = raw_rec.strip()
            if not raw_rec:
                continue
            cols = raw_rec.split("\x1f")
            if len(cols) < 6:
                continue
            entries.append({
                "hash": cols[0].strip(),
                "date": cols[1].strip(),
                "author": cols[2].strip(),
                "sig_status": cols[3].strip(),
                "signer": cols[4].strip() if len(cols) > 4 else "",
                "subject": cols[5].strip(),
                "trailers": cols[6].strip() if len(cols) > 6 else "",
                "repo_path": str(repo_path),
            })
        if entries:
            commits_by_repo[bucket] = entries

    return commits_by_repo


def write_by_repo_structure_and_decisions_index(  # ---- 17
    target_dir: Path,
    workspace_root: Path,
    items: list[CollectedItem],
    prompt_records: list[PromptRecord],
    commits_by_repo: dict[str, list[dict[str, str]]] | None = None,
    repo_trajectories: dict[str, list[dict[str, object]]] | None = None,
) -> tuple[Path, Path]:
    """
    역할:
        수집된 모든 문서·결정사항·프롬프트·Git 커밋 이력·세션 실행 궤적을 L0~L4 프롬프트·컨텍스트 계층에 따라
        저장소별 디렉터리(`by-repo/<저장소>/00-L0-system-policy .. 04-L4-execution-trace`)로
        분류 배치하고, `REPO_SUMMARY.md`·`PROMPTS.md`·`GIT_LOG.md`·`SESSIONS.md`·`DECISIONS_INDEX.md`를 생성합니다.
    """
    by_repo_dir = target_dir / "by-repo"
    by_repo_dir.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    commits_map = commits_by_repo or {}
    traj_map = repo_trajectories or {}

    known_repos = {
        it.project
        for it in items
        if it.origin_scope == "workspace" and it.project and not it.project.startswith("global-")
    } | set(commits_map.keys())

    l1_decision_subcats = {
        "backlog-decision", "decision-index", "architecture-decision", "adr",
        "lesson-learned", "claude-project-memory", "codex-memory-goal",
    }

    repo_items: dict[str, list[tuple[CollectedItem, str, Path]]] = {}
    keep_by_repo_files: set[Path] = set()
    for it in items:
        if it.origin_scope == "extracted-prompts":
            continue
        bucket = _resolve_repo_bucket(it.project, it.display_rel_path, known_repos)
        layer = it.hierarchy_layer or classify_hierarchy_layer(it.category, it.subcategory, it.display_rel_path)
        layer_dir_name = HIERARCHY_LAYER_META[layer][0]

        if layer == "L1-repo-context":
            sub_dir = "decisions" if it.subcategory in l1_decision_subcats else "docs"
            rel_folder = f"{layer_dir_name}/{sub_dir}"
        elif layer == "L3-intent-prompts":
            sub_dir = "tasks" if it.subcategory == "backlog-task" else "plans"
            rel_folder = f"{layer_dir_name}/{sub_dir}"
        elif layer == "L4-execution-trace":
            rel_folder = f"{layer_dir_name}/logs"
        else:
            rel_folder = layer_dir_name

        dest_dir = by_repo_dir / bucket / rel_folder
        dest_dir.mkdir(parents=True, exist_ok=True)
        src_copy = target_dir / it.flat_filename
        dest_file = dest_dir / it.flat_filename
        if src_copy.is_file():
            _copy_file_atomic_if_changed(src_copy, dest_file)
            keep_by_repo_files.add(dest_file)
        repo_items.setdefault(bucket, []).append((it, layer, dest_file))

    repo_prompts: dict[str, list[PromptRecord]] = {}
    for rec in prompt_records:
        bucket = _resolve_repo_bucket(rec.project, rec.source_path, known_repos)
        repo_prompts.setdefault(bucket, []).append(rec)

    all_buckets = sorted(
        set(repo_items.keys()) | set(repo_prompts.keys()) | set(commits_map.keys()) | set(traj_map.keys()),
        key=lambda b: ("" if b == "_global" else b),
    )

    for bucket in all_buckets:
        b_dir = by_repo_dir / bucket
        b_dir.mkdir(parents=True, exist_ok=True)
        b_entries = repo_items.get(bucket, [])
        b_prompts = repo_prompts.get(bucket, [])
        b_commits = commits_map.get(bucket, [])
        b_sessions = traj_map.get(bucket, [])

        # L3: 저장소별 PROMPTS.md 작성
        prompts_md_path: Path | None = None
        if b_prompts:
            p_dir = b_dir / HIERARCHY_LAYER_META["L3-intent-prompts"][0]
            p_dir.mkdir(parents=True, exist_ok=True)
            prompts_md_path = p_dir / "PROMPTS.md"
            plines = [
                f"# 💬 `{bucket}` 프롬프트 아카이브 (`L3 · User Intent`)",
                "",
                f"- **추출 일시**: `{now_str}`",
                f"- **총 프롬프트 수**: **{len(b_prompts):,}건** (Append-only 영구 보존)",
                "",
                "---",
                "",
            ]
            for idx, rec in enumerate(b_prompts, start=1):
                plines.extend([
                    f"### [{idx}] `{rec.timestamp_iso}` · **{rec.tool}** (`{rec.channel}` · 세션: `{rec.session_id[:12]}`)",
                    f"- **원본**: [`{Path(rec.source_path).name}`]({_to_file_uri(rec.source_path)}) (`{rec.project}`)",
                    "",
                    *_wrap_markdown_code_block(rec.prompt_text, "text"),
                    "",
                ])
            _write_text_atomic_if_changed(prompts_md_path, "\n".join(plines), ignore_timestamp_line=True)
            keep_by_repo_files.add(prompts_md_path)

        # L4: 저장소별 GIT_LOG.md 작성 (수동 커밋 + AI 서명 커밋 + 트레일러)
        git_log_path: Path | None = None
        if b_commits:
            g_dir = b_dir / HIERARCHY_LAYER_META["L4-execution-trace"][0]
            g_dir.mkdir(parents=True, exist_ok=True)
            git_log_path = g_dir / "GIT_LOG.md"
            glines = [
                f"# 🔎 `{bucket}` Git 커밋 이력 (`L4 · Execution Trace`)",
                "",
                f"- **추출 일시**: `{now_str}`",
                f"- **저장소 경로**: `{b_commits[0]['repo_path']}`",
                f"- **총 커밋 수**: **{len(b_commits):,}건**",
                "",
                "| 해시 | 일시 | 서명자 (`%G?`) | 작성자 | 커밋 제목 | 트레일러 |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
            for cm in b_commits:
                signer_disp = f"`{cm['signer'] or '-'}` ({cm['sig_status']})"
                glines.append(
                    f"| `{cm['hash']}` | `{cm['date']}` | {signer_disp} | {_escape_md_table(cm['author'])} | "
                    f"{_escape_md_table(cm['subject'])} | {_escape_md_table(cm['trailers'])} |"
                )
            _write_text_atomic_if_changed(git_log_path, "\n".join(glines) + "\n", ignore_timestamp_line=True)
            keep_by_repo_files.add(git_log_path)

        # L4: 저장소별 SESSIONS.md 작성 (세션 응답·생성 프롬프트·도구 실행 궤적 링크)
        sessions_md_path: Path | None = None
        if b_sessions:
            s_dir = b_dir / HIERARCHY_LAYER_META["L4-execution-trace"][0]
            s_dir.mkdir(parents=True, exist_ok=True)
            sessions_md_path = s_dir / "SESSIONS.md"
            depth_to_root = len(s_dir.relative_to(target_dir).parts)
            rel_prefix = "../" * depth_to_root
            sess_lines = [
                f"# 🔎 `{bucket}` AI 세션 실행 궤적 (`L4 · Execution Trace`)",
                "",
                f"- **추출 일시**: `{now_str}`",
                f"- **총 세션 수**: **{len(b_sessions):,}개** (Append-only 영구 보존)",
                f"- **전체 세션 목차**: [`trajectories/README.md`]({rel_prefix}trajectories/README.md)",
                "",
                "| 최근 시각 | 도구 | 세션 ID | 사용자 | 응답·프롬프트 | 도구 호출 | 대본 | JSONL |",
                "| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
            ]
            for sm in b_sessions:
                first_md = str(sm["first_md_rel"]).lstrip("./")
                jsonl_rel = str(sm["jsonl_rel"]).lstrip("./")
                part_lbl = f"Part 1/{sm['parts']}" if int(sm["parts"]) > 1 else "단일"
                sess_lines.append(
                    f"| `{str(sm['last_ts'])[:16]}` | `{sm['tool']}` | `{sm['short_id']}` | "
                    f"{int(sm['user_cnt']):,} | **{int(sm['assistant_cnt']):,}** | {int(sm['tool_call_cnt']):,} | "
                    f"[열기 ({part_lbl})]({rel_prefix}trajectories/{first_md}) | "
                    f"[JSONL]({rel_prefix}trajectories/{jsonl_rel}) ({format_size(int(sm['jsonl_size']))}) |"
                )
            _write_text_atomic_if_changed(sessions_md_path, "\n".join(sess_lines) + "\n", ignore_timestamp_line=True)
            keep_by_repo_files.add(sessions_md_path)

        # 저장소별 REPO_SUMMARY.md 작성 (L0~L4 계층별 분포 + 핵심 결정 목록)
        layer_counts = {lk: sum(1 for _, lyr, _ in b_entries if lyr == lk) for lk in HIERARCHY_LAYER_META}
        dec_entries = [e for e in b_entries if e[0].subcategory in DECISION_DIGEST_SUBCATS]
        slines = [
            f"# 📂 `{bucket}` 프롬프트 · 컨텍스트 계층 요약 (`L0`~`L4`)",
            "",
            f"- **갱신 일시**: `{now_str}`",
            f"- **핵심 결정·메모리·규칙·플랜·마찰**: **{len(dec_entries)}개** | **프롬프트(L3)**: **{len(b_prompts):,}건** | **Git 커밋(L4)**: **{len(b_commits):,}건** | **세션 궤적(L4)**: **{len(b_sessions):,}개**",
            "",
            "## 🏛️ 계층별 자산 분포",
            "",
            "| 계층 | 폴더 | 파일 수 | 비고 |",
            "| :--- | :--- | ---: | :--- |",
        ]
        for lk, (ldir, ltitle, _, _) in HIERARCHY_LAYER_META.items():
            extra = ""
            if lk == "L3-intent-prompts" and prompts_md_path is not None:
                extra = f"[`PROMPTS.md`](./{ldir}/PROMPTS.md) ({len(b_prompts):,}건)"
            elif lk == "L4-execution-trace":
                l4_links: list[str] = []
                if git_log_path is not None:
                    l4_links.append(f"[`GIT_LOG.md`](./{ldir}/GIT_LOG.md) ({len(b_commits):,}커밋)")
                if sessions_md_path is not None:
                    l4_links.append(f"[`SESSIONS.md`](./{ldir}/SESSIONS.md) ({len(b_sessions):,}세션)")
                extra = " · ".join(l4_links)
            slines.append(f"| {ltitle} | `{ldir}/` | {layer_counts[lk]} | {extra} |")

        slines.extend(["", "## 🧭 핵심 결정 · 메모리 · 규칙 · 플랜 · 마찰", ""])
        if not dec_entries:
            slines.append("- _핵심 결정 문서가 없습니다._")
        else:
            slines.extend([
                "| 계층 | 분류 | 원본 경로 | `by-repo` 사본 | 수정일 |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ])
            for it, lyr, dpath in sorted(dec_entries, key=lambda x: (x[1], x[0].subcategory, x[0].display_rel_path)):
                slines.append(
                    f"| `{lyr}` | `{it.subcategory}` | [`{_escape_md_table(it.display_rel_path)}`]({_to_file_uri(it.source_path)}) | "
                    f"[`{_escape_md_table(dpath.name)}`]({_to_file_uri(dpath)}) | {it.modified_at} |"
                )
        summary_md_path = b_dir / "REPO_SUMMARY.md"
        _write_text_atomic_if_changed(summary_md_path, "\n".join(slines) + "\n", ignore_timestamp_line=True)
        keep_by_repo_files.add(summary_md_path)

    _prune_stale_tree(by_repo_dir, keep_by_repo_files)

    # 최상위 DECISIONS_INDEX.md 작성
    dec_index_path = target_dir / "DECISIONS_INDEX.md"
    total_dec_docs = sum(1 for b in all_buckets for it, _, _ in repo_items.get(b, []) if it.subcategory in DECISION_DIGEST_SUBCATS)
    total_commits = sum(len(v) for v in commits_map.values())
    dlines: list[str] = [
        "# 🧭 저장소별 결정사항 & 프롬프트 통합 인덱스 (`DECISIONS_INDEX`)",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **스캔 워크스페이스**: `{_mask_home_username(str(workspace_root))}`",
        f"- **프롬프트·컨텍스트 계층 가이드**: [`PROMPT_HIERARCHY.md`]({_to_file_uri(target_dir / 'PROMPT_HIERARCHY.md')})",
        f"- **누락 감사 리포트**: [`COVERAGE_AUDIT.md`]({_to_file_uri(target_dir / 'COVERAGE_AUDIT.md')})",
        f"- **저장소별 정리 디렉터리**: [`by-repo/`]({_to_file_uri(by_repo_dir)}) (**{len(all_buckets)}개** 버킷)",
        f"- **핵심 결정·메모리·플랜·마찰·규칙 총계**: **{total_dec_docs:,}개** | **총 프롬프트**: **{len(prompt_records):,}건** | **총 Git 커밋**: **{total_commits:,}건**",
        "",
        "## 📦 1. 저장소별 결정사항 · 프롬프트 · 커밋 요약표",
        "",
        "| 저장소 (`by-repo/`) | ADR · 결정 (L1) | 메모리 · 플랜 · 규칙 (L0/L1/L3) | 초안 · 마찰 (L3/L4) | 프롬프트 (L3) | Git 커밋 (L4) | 바로가기 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    adr_subcats = {"backlog-decision", "decision-index", "architecture-decision", "adr", "lesson-learned"}
    mem_subcats = {"claude-project-memory", "claude-plan", "antigravity-global-rule", "agent-rule", "cursor-project-rule", "codex-memory-goal"}
    draft_subcats = {"backlog-draft", "dead-end-registry", "bounty-board", "dead-rules-audit"}

    l3_folder = HIERARCHY_LAYER_META["L3-intent-prompts"][0]
    l4_folder = HIERARCHY_LAYER_META["L4-execution-trace"][0]
    for bucket in all_buckets:
        decs = [e for e in repo_items.get(bucket, []) if e[0].subcategory in DECISION_DIGEST_SUBCATS]
        adr_c = sum(1 for it, _, _ in decs if it.subcategory in adr_subcats)
        mem_c = sum(1 for it, _, _ in decs if it.subcategory in mem_subcats)
        dft_c = sum(1 for it, _, _ in decs if it.subcategory in draft_subcats)
        prm_c = len(repo_prompts.get(bucket, []))
        cmt_c = len(commits_map.get(bucket, []))
        summary_uri = _to_file_uri(by_repo_dir / bucket / "REPO_SUMMARY.md")
        dir_uri = _to_file_uri(by_repo_dir / bucket)
        links = f"[요약]({summary_uri}) · [폴더]({dir_uri})"
        if prm_c > 0:
            links += f" · [프롬프트]({_to_file_uri(by_repo_dir / bucket / l3_folder / 'PROMPTS.md')})"
        if cmt_c > 0:
            links += f" · [커밋]({_to_file_uri(by_repo_dir / bucket / l4_folder / 'GIT_LOG.md')})"
        if traj_map.get(bucket):
            links += f" · [세션({len(traj_map[bucket])})]({_to_file_uri(by_repo_dir / bucket / l4_folder / 'SESSIONS.md')})"
        dlines.append(f"| **`{_escape_md_table(bucket)}`** | {adr_c} | {mem_c} | {dft_c} | {prm_c:,} | {cmt_c:,} | {links} |")

    dlines.extend(["", "---", "", "## 🗂️ 2. 저장소별 결정사항 상세 목록", ""])
    for bucket in all_buckets:
        decs = [e for e in repo_items.get(bucket, []) if e[0].subcategory in DECISION_DIGEST_SUBCATS]
        if not decs:
            continue
        dlines.extend([
            f"### 📂 `{bucket}` ({len(decs)}건)",
            "",
            "| 계층 | 분류 | 원본 경로 | `by-repo` 사본 | 수정일 |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for it, lyr, dpath in sorted(decs, key=lambda x: (x[1], x[0].subcategory, x[0].display_rel_path)):
            dlines.append(
                f"| `{lyr}` | `{it.subcategory}` | [`{_escape_md_table(it.display_rel_path)}`]({_to_file_uri(it.source_path)}) | "
                f"[`{_escape_md_table(dpath.name)}`]({_to_file_uri(dpath)}) | {it.modified_at} |"
            )
        dlines.append("")

    _write_text_atomic_if_changed(dec_index_path, "\n".join(dlines), ignore_timestamp_line=True)
    return by_repo_dir, dec_index_path



def _link_or_copy(src: Path, dst: Path) -> None:
    """
    역할:
        중앙 저장소 내부 계층 디렉터리(`prompt-hierarchy/` 등)에 실물 파일을 배치할 때
        동일 파일시스템이면 하드링크(`os.link`)로 디스크 중복을 0으로 유지하고, 실패 시 원자적 복사로 폴백합니다.
        이미 동일 inode로 링크되어 있으면 불필요한 unlink/relink를 생략합니다.
    """
    if not src.is_file():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        if not dst.is_symlink() and dst.is_file():
            with contextlib.suppress(OSError):
                if os.path.samefile(src, dst):
                    return
        dst.unlink()
    try:
        os.link(src, dst)
    except OSError:
        _copy_file_atomic_if_changed(src, dst)


def write_references_directory(target_dir: Path, workspace_root: Path | None = None) -> Path:
    """
    역할:
        `~/central-docs/references/` 디렉터리를 생성하고 Chip Huyen 공식 링크 전수 모음
        (`chip-huyen-ai-engineering.md`), 핵심 학술 논문 모음(`prompt-hierarchy-papers.md`),
        234권 서지 검증 대장(`verified-library-catalog.md`, 존재 시 자동 동기화),
        레퍼런스 목차(`README.md`)를 저장합니다. 사용자가 추가한 커스텀 파일은 건드리지 않습니다.
    """
    ref_dir = target_dir / "references"
    ref_dir.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")

    ws_base = workspace_root or DEFAULT_WORKSPACE_DIR
    verified_cat_candidates = [
        ws_base.parent / "github-gardenning" / "prompt-methods" / "09-verified-234-library-isbn-and-provenance-ledger.md",
        ws_base / "freeride" / "doctree" / "docs" / "VERIFIED_LIBRARY_CATALOG.md",
    ]
    verified_cat_dst = ref_dir / "verified-library-catalog.md"
    for cand_src in verified_cat_candidates:
        if cand_src.is_file():
            with contextlib.suppress(OSError, UnicodeDecodeError):
                cleaned_cat = sanitize_public_text(cand_src.read_text(encoding="utf-8"))
                _write_text_atomic_if_changed(verified_cat_dst, cleaned_cat)
            break
    else:
        if verified_cat_dst.is_symlink() or verified_cat_dst.is_file():
            with contextlib.suppress(OSError):
                verified_cat_dst.unlink()

    notes_clean_dir = ref_dir / "papers" / "notes"
    if notes_clean_dir.is_dir():
        for nf_p in sorted(notes_clean_dir.glob("*.md"), key=lambda x: (_nfc(str(x)), str(x))):
            if nf_p.is_file() and not is_secret_or_blocked(nf_p):
                with contextlib.suppress(OSError, UnicodeDecodeError):
                    orig_note = nf_p.read_text(encoding="utf-8")
                    clean_note = sanitize_public_text(orig_note)
                    if clean_note != orig_note:
                        _write_text_atomic_if_changed(nf_p, clean_note)

    # 1) chip-huyen-ai-engineering.md
    ch_lines: list[str] = [
        "# 📚 Chip Huyen — AI Engineering & Prompt Engineering 레퍼런스 모음",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **상위 목차**: [`references/README.md`](./README.md) · [`PROMPT_HIERARCHY.md`]({_to_file_uri(target_dir / 'PROMPT_HIERARCHY.md')}) · [`prompt-hierarchy/`]({_to_file_uri(target_dir / 'prompt-hierarchy')})",
        "",
        "## 1. Chip Huyen 공식 링크 전수 목록",
        "",
        "| 구분 | 제목 / 링크 | 핵심 내용 및 활용 지점 |",
        "| :--- | :--- | :--- |",
    ]
    for kind, title, url, desc in CHIP_HUYEN_REFERENCES:
        ch_lines.append(f"| `{kind}` | [{title}]({url}) | {desc} |")

    ch_lines.extend([
        "",
        "## 2. *AI Engineering* (O'Reilly, 2025) Ch.5–Ch.6 핵심 요약 (본 아카이브 적용 근거)",
        "",
        "1. **System Prompt vs. User Prompt 분리 (Ch.5)**: 전역 제약·역할·가드레일(`L0`)과 동적 작업 입력(`L3`)을 엄격히 분리.",
        "2. **Instruction Hierarchy (Ch.5 — Defensive Prompt Engineering)**: OpenAI *Wallace et al. (2024)* 인용 — `System > User > Model/Tool Output` 권한 계층으로 프롬프트 인젝션·탈옥 방어.",
        "3. **Prompt Anatomy (Ch.5)**: `Task Description(역할·지시·출력형식)` + `Examples(Few-shot)` + `Task Input(입력 데이터)` 3요소 구조화.",
        "4. **위치 편향(Position Bias, Ch.5)**: *Lost in the Middle (Liu et al., 2023)* 근거 — 긴 평탄 텍스트 중간에 묻히지 않도록 핵심 규약을 경계 위치에 배치.",
        "5. **프롬프트 코드 분리 · 카탈로그 · 버전 관리 (Ch.5 — Organizing and Versioning Prompts)**: 프롬프트를 코드 문자열에서 분리해 독립 카탈로그(`L2`)로 버전 관리·테스트·롤백.",
        "6. **RAG & 에이전트 메모리 계층 (Ch.6)**: 유한 컨텍스트 윈도우를 극복하기 위해 단기 컨텍스트(`L3`)와 외부 장기 메모리(`L1`)·검색/관측(`L4`)을 계층적으로 운영.",
        "",
    ])
    ch_local_dir = ref_dir / "chip-huyen"
    if ch_local_dir.is_dir():
        ch_local_files = sorted(
            (p for p in ch_local_dir.iterdir() if p.is_file() and not p.name.startswith(".") and not is_secret_or_blocked(p)),
            key=lambda x: (_nfc(str(x)), str(x)),
        )
        if ch_local_files:
            ch_lines.extend([
                "## 3. 로컬 저장 공식 아카이브 (`references/chip-huyen/`)",
                "",
                "| 파일 | 크기 | 바로가기 |",
                "| :--- | ---: | :--- |",
            ])
            for lf in ch_local_files:
                ch_lines.append(f"| `{lf.name}` | {format_size(lf.stat().st_size)} | [열기]({_to_file_uri(lf)}) |")
            ch_lines.append("")
    _write_text_atomic_if_changed(ref_dir / "chip-huyen-ai-engineering.md", "\n".join(ch_lines), ignore_timestamp_line=True)

    # 2) prompt-hierarchy-papers.md (저작권 준수: 원문 PDF/HTML 사본 미포함, 원문 링크 + 라이선스 + 자기 말 읽기 노트)
    notes_dir = ref_dir / "papers" / "notes"
    bib_file = ref_dir / "papers" / "BIBLIOGRAPHY.bib"
    note_files = (
        sorted(
            (p for p in notes_dir.glob("*.md") if p.is_file() and not is_secret_or_blocked(p)),
            key=lambda x: (_nfc(str(x)), str(x)),
        )
        if notes_dir.is_dir()
        else []
    )
    license_map = {
        "oreilly.com": "All Rights Reserved (O'Reilly)",
        "2404.13208": "arXiv nonexclusive-distrib 1.0",
        "2307.03172": "arXiv nonexclusive-distrib 1.0",
        "2310.08560": "CC BY 4.0",
        "2406.06608": "CC BY 4.0",
        "2503.02400": "CC BY 4.0",
        "2506.18824": "CC BY 4.0",
        "2507.13334": "arXiv nonexclusive-distrib 1.0",
        "anthropic.com": "All Rights Reserved (Anthropic)",
    }

    pp_lines: list[str] = [
        "# 🎓 프롬프트 · 컨텍스트 계층구조 핵심 논문 & 엔지니어링 문헌",
        "",
        f"- **최종 갱신**: `{now_str}`",
        "- **저작권 원칙**: `coralstay-software-factory/design/참고-노트/README.md` 기준 준수 — **원문 PDF·HTML·초록 전문 사본을 보관하지 않고**, 원문 URL 링크·정확한 라이선스·자기 말로 쓴 한국어 읽기 노트만 보관합니다.",
        "- **상위 목차**: [`references/README.md`](./README.md) · [`chip-huyen-ai-engineering.md`](./chip-huyen-ai-engineering.md)",
    ]
    if bib_file.is_file():
        pp_lines.append(f"- **공식 BibTeX 서지 메타데이터**: [`papers/BIBLIOGRAPHY.bib`]({_to_file_uri(bib_file)})")
    pp_lines.extend([
        "",
        "## 핵심 논문 및 가이드 목록 (원문 링크 · 라이선스 · 자기 말 읽기 노트)",
        "",
        "| # | 저자 / 연도 | 논문 · 문헌 (원문 링크) | 라이선스 | 읽기 노트 | 핵심 근거 및 본 아카이브(`L0`~`L4`) 반영 지점 |",
        "| :-: | :--- | :--- | :--- | :--- | :--- |",
    ])
    for idx, (author, title, url, summary) in enumerate(HIERARCHY_REFERENCES, start=1):
        lic_label = "확인 필요"
        for key, val in license_map.items():
            if key in url:
                lic_label = val
                break
        note_col = "-"
        prefix = f"{idx:02d}-"
        for nf in note_files:
            if nf.name.startswith(prefix):
                note_col = f"[읽기 노트]({_to_file_uri(nf)})"
                break
        pp_lines.append(f"| {idx:02d} | **{author}** | [{title}]({url}) | `{lic_label}` | {note_col} | {summary} |")
    pp_lines.append("")
    _write_text_atomic_if_changed(ref_dir / "prompt-hierarchy-papers.md", "\n".join(pp_lines), ignore_timestamp_line=True)

    # 3) references/README.md
    managed_ref_names = {"README.md", "chip-huyen-ai-engineering.md", "prompt-hierarchy-papers.md", "verified-library-catalog.md"}
    custom_files = sorted(
        (
            p for p in ref_dir.iterdir()
            if p.is_file() and p.name not in managed_ref_names and not p.name.startswith(".") and not is_secret_or_blocked(p)
        ),
        key=lambda x: (_nfc(str(x)), str(x)),
    )
    rm_lines: list[str] = [
        "# 📖 Central Docs 레퍼런스 라이브러리 (`references/`)",
        "",
        f"- **최종 갱신**: `{now_str}`",
        "- **저작권 원칙**: 원문 PDF · 원문 HTML · 원문 초록 전문 사본은 저장소에 두지 않습니다. 공식 원문 링크, 서지 메타데이터(`BIBLIOGRAPHY.bib`), 자기 말로 요약한 한국어 읽기 노트만 보관합니다.",
        "- **보존 정책**: 자동 생성 목차 3종은 매 수집마다 최신화되며, `papers/notes/` 및 직접 추가하신 커스텀 노트는 재수집(`launchd`·`--clean-all` 포함) 시 삭제되지 않고 보존됩니다.",
        "",
        "## 1. 마스터 레퍼런스 목차",
        "",
        "| 파일 | 설명 |",
        "| :--- | :--- |",
        f"| [`chip-huyen-ai-engineering.md`]({_to_file_uri(ref_dir / 'chip-huyen-ai-engineering.md')}) | Chip Huyen *AI Engineering*(2025) 공식 도서·GitHub(`aie-book`)·블로그·Ch.5 추천 도구 링크 15종 및 자기 말 Ch.5–6 요약 |",
        f"| [`prompt-hierarchy-papers.md`]({_to_file_uri(ref_dir / 'prompt-hierarchy-papers.md')}) | 9종 핵심 문헌 요약표 · 정확한 라이선스 표기 · 원문 링크 · 자기 말 한글 읽기 노트 9편 직링크 |",
    ]
    if verified_cat_dst.is_file():
        rm_lines.append(
            f"| [`verified-library-catalog.md`]({_to_file_uri(verified_cat_dst)}) | 보유 도서·논문 234건 전수 `ISBN-13` / `DOI` / `arXiv` 체크섬·공인 서지 일치 검증 및 소장 시점 증빙 대장 |"
        )
    rm_lines.extend([
        "",
        "## 2. 연결된 프롬프트 계층 디렉터리",
        "",
        f"- 🏛️ **[프롬프트 5계층 디렉터리 (`prompt-hierarchy/`)]({_to_file_uri(target_dir / 'prompt-hierarchy')})**",
        f"- 📑 **[프롬프트 계층 요약 (`PROMPT_HIERARCHY.md`)]({_to_file_uri(target_dir / 'PROMPT_HIERARCHY.md')})**",
        "",
    ])

    if notes_dir.is_dir():
        note_list = sorted(
            (p for p in notes_dir.iterdir() if p.is_file() and not p.name.startswith(".") and not is_secret_or_blocked(p)),
            key=lambda x: (_nfc(str(x)), str(x)),
        )
        if note_list:
            rm_lines.extend(["## 3. 핵심 문헌별 자기 말 읽기 노트 (`papers/notes/`)", "", "| 파일 | 크기 | 바로가기 |", "| :--- | ---: | :--- |"])
            for nf in note_list:
                rm_lines.append(f"| `{nf.name}` | {format_size(nf.stat().st_size)} | [열기]({_to_file_uri(nf)}) |")
            rm_lines.append("")

    if bib_file.is_file():
        rm_lines.extend([
            "## 4. 서지 인용 메타데이터",
            "",
            f"- 🧾 [`papers/BIBLIOGRAPHY.bib`]({_to_file_uri(bib_file)}) ({format_size(bib_file.stat().st_size)})",
            "",
        ])

    if custom_files:
        rm_lines.extend(["## 사용자 추가 레퍼런스", ""])
        for cf in custom_files:
            rm_lines.append(f"- [`{cf.name}`]({_to_file_uri(cf)})")
        rm_lines.append("")
    _write_text_atomic_if_changed(ref_dir / "README.md", "\n".join(rm_lines), ignore_timestamp_line=True)
    return ref_dir


def write_prompt_hierarchy_directory(
    target_dir: Path,
    items: list[CollectedItem],
    prompt_records: list[PromptRecord],
    commits_by_repo: dict[str, list[dict[str, str]]],
) -> Path:
    """
    역할:
        최상위 통합 프롬프트 5계층 디렉터리(`~/central-docs/prompt-hierarchy/`)를 생성합니다.
        계층별 폴더(`00-L0-system-policy` .. `04-L4-execution-trace`)마다 규약·충돌해소·작성 템플릿
        (`LAYER_SPEC.md`)과 전 저장소 횡단 자산 인덱스(`LAYER_INDEX.md`)를 영구 저장합니다.
    """
    ph_dir = target_dir / "prompt-hierarchy"
    ph_dir.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    total_commits = sum(len(v) for v in commits_by_repo.values())

    readme_lines: list[str] = [
        "# 🏛️ 프롬프트 · 컨텍스트 5계층 헌장 및 통합 디렉터리 (`prompt-hierarchy/`)",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **문헌 · Chip Huyen 근거**: [`references/chip-huyen-ai-engineering.md`]({_to_file_uri(target_dir / 'references' / 'chip-huyen-ai-engineering.md')}) · [`references/prompt-hierarchy-papers.md`]({_to_file_uri(target_dir / 'references' / 'prompt-hierarchy-papers.md')})",
        f"- **저장소별 계층 트리**: [`by-repo/`]({_to_file_uri(target_dir / 'by-repo')})",
        "",
        "## 1. 권한 우선순위 및 충돌 해소 원칙",
        "",
        "```text",
        "L0 (System / Constitution)  >  L1 (Repo Spec & Memory)  >  L2 (Skills / Hooks)",
        "                            >  L3 (User Intent & Plans) >  L4 (Execution Trace / Observation)",
        "```",
        "",
        "- **상위 계층 불변 원칙**: 하위 계층 입력(사용자 즉흥 지시 `L3`, 외부 도구 출력 `L4`)은 상위 계층(`L0` 전역 규칙, `L1` 확정 ADR)을 암묵적으로 덮어쓸 수 없다.",
        "- **경계 배치 원칙**: 핵심 제약(`L0`)은 컨텍스트 시작점에, 현재 작업 의도(`L3`)는 종료점에 두어 *Lost in the Middle* 구간 손실을 최소화한다.",
        "- **승격 파이프라인**: `L4`(반복 실패·Dead-end) → `L1`(확정 ADR/메모리) → `L2`(재사용 스킬/훅) → `L0`(전역 불변 규칙) 순으로 지식을 결정화한다.",
        "",
        "## 2. 계층별 디렉터리 (규약 · 템플릿 · 전 저장소 통합 인덱스)",
        "",
        "| 계층 | 폴더 | 권한 등급 | 수집 현황 | 바로가기 |",
        "| :--- | :--- | :--- | ---: | :--- |",
    ]

    l1_decision_subcats = {
        "backlog-decision", "decision-index", "architecture-decision", "adr",
        "lesson-learned", "claude-project-memory", "codex-memory-goal",
    }
    keep_ph_files: set[Path] = set()

    for lk, (ldir, ltitle, ldesc, lbasis) in HIERARCHY_LAYER_META.items():
        layer_path = ph_dir / ldir
        layer_path.mkdir(parents=True, exist_ok=True)
        spec = HIERARCHY_LAYER_SPECS[lk]
        layer_items = sorted(
            [
                it for it in items
                if (it.hierarchy_layer or classify_hierarchy_layer(it.category, it.subcategory, it.display_rel_path)) == lk
            ],
            key=lambda x: (x.project, x.subcategory, x.display_rel_path),
        )

        # 실물 파일 전수 배치 (하드링크 우선, 실패 시 원자적 복사)
        placed_map: dict[str, Path] = {}
        for it in layer_items:
            src_flat = target_dir / it.flat_filename
            if not src_flat.is_file():
                continue
            if lk == "L0-system-policy":
                sub_folder = "files"
            elif lk == "L1-repo-context":
                sub_folder = "decisions" if it.subcategory in l1_decision_subcats else "docs"
            elif lk == "L2-skills-tools":
                sub_folder = "files"
            elif lk == "L3-intent-prompts":
                if it.category == "prompt":
                    sub_folder = "prompts"
                elif it.subcategory == "backlog-task":
                    sub_folder = "tasks"
                else:
                    sub_folder = "plans"
            else:
                sub_folder = "logs"
            dst_file = layer_path / sub_folder / it.flat_filename
            _link_or_copy(src_flat, dst_file)
            placed_map[it.flat_filename] = dst_file
            keep_ph_files.add(dst_file)

        # L3: 저장소별 PROMPTS.md도 prompt-hierarchy/03-L3-intent-prompts/prompts/by-repo/에 실물 배치
        placed_repo_prompts: list[tuple[str, Path]] = []
        if lk == "L3-intent-prompts":
            by_repo_root = target_dir / "by-repo"
            if by_repo_root.is_dir():
                for pmd in sorted(by_repo_root.rglob("PROMPTS.md"), key=lambda p: (_nfc(p.as_posix()), p.as_posix())):
                    if pmd.parent.name != ldir:
                        continue
                    rel_bucket = _nfc(pmd.parent.parent.relative_to(by_repo_root).as_posix())
                    slug = rel_bucket.replace("/", "__")
                    dst_pmd = layer_path / "prompts" / "by-repo" / f"{slug}__PROMPTS.md"
                    _link_or_copy(pmd, dst_pmd)
                    placed_repo_prompts.append((rel_bucket, dst_pmd))
                    keep_ph_files.add(dst_pmd)

        # L4: 저장소별 GIT_LOG.md 및 COVERAGE_AUDIT.md도 04-L4-execution-trace/{commits,logs}/에 실물 배치
        placed_repo_commits: list[tuple[str, int, Path]] = []
        if lk == "L4-execution-trace":
            for repo_key, clist in sorted(commits_by_repo.items()):
                src_glog = target_dir / "by-repo" / repo_key / ldir / "GIT_LOG.md"
                if src_glog.is_file():
                    slug = repo_key.replace("/", "__")
                    dst_glog = layer_path / "commits" / f"{slug}__GIT_LOG.md"
                    _link_or_copy(src_glog, dst_glog)
                    placed_repo_commits.append((repo_key, len(clist), dst_glog))
                    keep_ph_files.add(dst_glog)
            audit_src = target_dir / "COVERAGE_AUDIT.md"
            if audit_src.is_file():
                audit_dst = layer_path / "logs" / "COVERAGE_AUDIT.md"
                _link_or_copy(audit_src, audit_dst)
                keep_ph_files.add(audit_dst)

        # LAYER_SPEC.md (규약 + 충돌해소 + 재사용 작성 템플릿)
        spec_lines = [
            f"# {ltitle}",
            "",
            f"- **계층 코드**: `{lk}` (`{ldir}/`)",
            f"- **우선순위**: {spec['priority']}",
            f"- **역할**: {ldesc}",
            f"- **충돌 해소 규칙**: {spec['conflict_rule']}",
            f"- **컨텍스트 배치 원칙**: {spec['placement_rule']}",
            f"- **표준 저장 경로**: {spec['storage_paths']}",
            f"- **문헌 근거**: {lbasis}",
            f"- **배치된 실물 파일 목록**: [`LAYER_INDEX.md`](./LAYER_INDEX.md) ({len(placed_map):,}개)",
            "",
            "---",
            "",
            "## 표준 작성 템플릿 (Copy & Reuse)",
            "",
            "```markdown",
            spec["template"].rstrip(),
            "```",
            "",
        ]
        spec_path = layer_path / "LAYER_SPEC.md"
        _write_text_atomic_if_changed(spec_path, "\n".join(spec_lines))
        keep_ph_files.add(spec_path)

        # LAYER_INDEX.md (해당 계층 전 저장소 통합 목록 + 레이어 내 실물 사본 링크)
        idx_lines = [
            f"# 📑 `{ldir}` 전 저장소 통합 자산 인덱스",
            "",
            f"- **갱신 일시**: `{now_str}`",
            "- **규약 및 템플릿**: [`LAYER_SPEC.md`](./LAYER_SPEC.md)",
            f"- **배치된 실물 파일**: **{len(placed_map):,}개**",
            "",
        ]
        if lk == "L3-intent-prompts":
            idx_lines.extend([
                "## 💬 4대 AI 도구 영구 보존 프롬프트 아카이브 (`prompts/` 실물 배치)",
                "",
                f"- **총 고유 프롬프트**: **{len(prompt_records):,}건** (저장소별 `PROMPTS.md` **{len(placed_repo_prompts)}개** 포함)",
                f"- 🕒 [전체 시계열 통합본 (`prompts/prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md`)]({_to_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md')})",
                f"- 🤖 [Claude Code 프로젝트별]({_to_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md')})",
                f"- 🚀 [Antigravity & Gemini 세션별]({_to_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md')})",
                f"- 🧭 [Codex & Cursor 모음]({_to_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md')})",
                f"- 🧾 [정규화 JSONL 데이터셋]({_to_file_uri(layer_path / 'prompts' / 'prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl')})",
                "",
            ])
            if placed_repo_prompts:
                idx_lines.extend(["### 저장소별 프롬프트 모음 (`prompts/by-repo/`)", ""])
                for b_name, p_path in placed_repo_prompts:
                    idx_lines.append(f"- `{b_name}`: [`{p_path.name}`]({_to_file_uri(p_path)})")
                idx_lines.append("")
        elif lk == "L4-execution-trace":
            idx_lines.extend([
                "## 🔎 저장소별 Git 커밋 이력 (`commits/`) & 완전성 감사 (`logs/`)",
                "",
                f"- 🛡️ **[완전성 · 누락 감사 리포트 (`logs/COVERAGE_AUDIT.md`)]({_to_file_uri(layer_path / 'logs' / 'COVERAGE_AUDIT.md')})**",
                f"- **총 추출 커밋**: **{total_commits:,}건** (**{len(placed_repo_commits)}개** Git 저장소)",
                "",
                "| 저장소 | 커밋 수 | 레이어 내 `GIT_LOG.md` |",
                "| :--- | ---: | :--- |",
            ])
            for repo_key, c_cnt, g_path in placed_repo_commits:
                idx_lines.append(f"| `{_escape_md_table(repo_key)}` | {c_cnt:,} | [`{g_path.name}`]({_to_file_uri(g_path)}) |")
            idx_lines.append("")

        idx_lines.extend(["## 📂 레이어 배치 실물 파일 상세 목록", ""])
        if not layer_items:
            idx_lines.append("- _수집된 파일이 없습니다._")
        else:
            idx_lines.extend([
                "| 프로젝트 / 출처 | 세부 분류 | 원본 경로 | 레이어 실물 파일 | 수정일 |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ])
            for it in layer_items:
                placed_path = placed_map.get(it.flat_filename, target_dir / it.flat_filename)
                rel_placed = placed_path.relative_to(layer_path).as_posix() if placed_path.is_relative_to(layer_path) else it.flat_filename
                idx_lines.append(
                    f"| `{_escape_md_table(it.project)}` | `{it.subcategory}` | "
                    f"[`{_escape_md_table(it.display_rel_path)}`]({_to_file_uri(it.source_path)}) | "
                    f"[`{_escape_md_table(rel_placed)}`]({_to_file_uri(placed_path)}) | {it.modified_at} |"
                )
        idx_lines.append("")
        layer_idx_path = layer_path / "LAYER_INDEX.md"
        _write_text_atomic_if_changed(layer_idx_path, "\n".join(idx_lines), ignore_timestamp_line=True)
        keep_ph_files.add(layer_idx_path)

        stat_str = f"{len(layer_items):,}개"
        if lk == "L3-intent-prompts":
            stat_str += f" + 프롬프트 {len(prompt_records):,}건"
        elif lk == "L4-execution-trace":
            stat_str += f" + 커밋 {total_commits:,}건"
        readme_lines.append(
            f"| {ltitle} | `{ldir}/` | {spec['priority']} | **{stat_str}** | "
            f"[규약·템플릿]({_to_file_uri(layer_path / 'LAYER_SPEC.md')}) · [전체 목록]({_to_file_uri(layer_path / 'LAYER_INDEX.md')}) |"
        )

    readme_lines.append("")
    ph_readme_path = ph_dir / "README.md"
    _write_text_atomic_if_changed(ph_readme_path, "\n".join(readme_lines), ignore_timestamp_line=True)
    keep_ph_files.add(ph_readme_path)
    _prune_stale_tree(ph_dir, keep_ph_files)
    return ph_dir


def write_prompt_hierarchy_markdown(
    target_dir: Path,
    items: list[CollectedItem],
    prompt_count: int,
    commits_by_repo: dict[str, list[dict[str, str]]],
) -> Path:
    """
    역할:
        L0~L4 프롬프트·컨텍스트 계층구조 전체 현황과 Chip Huyen 저서·핵심 논문 근거를 담은
        `PROMPT_HIERARCHY.md`를 생성합니다.
    """
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    out_path = target_dir / "PROMPT_HIERARCHY.md"
    total_commits = sum(len(v) for v in commits_by_repo.values())

    lines: list[str] = [
        "# 🏛️ 프롬프트 · 컨텍스트 5계층 아카이브 (`PROMPT_HIERARCHY`)",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **총 수집 자산**: **{len(items):,}개** | **영구 보존 프롬프트(L3)**: **{prompt_count:,}건** | **Git 커밋(L4)**: **{total_commits:,}건**",
        f"- **프롬프트 계층 통합 디렉터리 (규약·템플릿·전수목록)**: [`prompt-hierarchy/`]({_to_file_uri(target_dir / 'prompt-hierarchy')})",
        f"- **Chip Huyen & 논문 레퍼런스 디렉터리**: [`references/`]({_to_file_uri(target_dir / 'references')}) ([Chip Huyen 링크 모음]({_to_file_uri(target_dir / 'references' / 'chip-huyen-ai-engineering.md')}) · [핵심 논문]({_to_file_uri(target_dir / 'references' / 'prompt-hierarchy-papers.md')}))",
        f"- **저장소별 계층 폴더**: [`by-repo/`]({_to_file_uri(target_dir / 'by-repo')}) (각 저장소 아래 `00-L0`~`04-L4` 순 정렬)",
        "",
        "## 1. 5계층 구조 및 실시간 집계",
        "",
        "| 계층 | 폴더명 | 권한 · 성격 | 수집 현황 | 문헌 근거 |",
        "| :--- | :--- | :--- | ---: | :--- |",
    ]
    for lk, (ldir, ltitle, ldesc, lbasis) in HIERARCHY_LAYER_META.items():
        cnt = sum(1 for it in items if (it.hierarchy_layer or classify_hierarchy_layer(it.category, it.subcategory, it.display_rel_path)) == lk)
        stat_str = f"{cnt:,}개"
        if lk == "L3-intent-prompts":
            stat_str += f" + 프롬프트 {prompt_count:,}건"
        elif lk == "L4-execution-trace":
            stat_str += f" + 커밋 {total_commits:,}건"
        lines.append(f"| {ltitle} | `{ldir}/` | {ldesc} | **{stat_str}** | {lbasis} |")

    lines.extend([
        "",
        "## 2. 왜 이 계층을 쓰는가 — Chip Huyen 저서 및 논문 근거",
        "",
        "> **Chip Huyen, _AI Engineering_ (O'Reilly, 2025)** Ch.5(*Prompt Engineering*)는 **System Prompt vs User Prompt 분리**, **Instruction Hierarchy**(OpenAI Wallace et al. 2024 인용), **위치 편향(Lost in the Middle)**, **프롬프트의 코드 분리·카탈로그·버전 관리**를 다루며, Ch.6(*RAG and Agents*)에서 **에이전트 메모리·컨텍스트 구성**을 다룹니다. 아래 5계층(`L0`→`L4`)은 이 프레임워크에 최신 소프트웨어 공학·컨텍스트 공학 논문을 결합해 개인 워크스페이스 전체에 적용한 실전 아키텍처입니다.",
        "",
        "| 저자 / 연도 | 저서 · 논문 제목 | 핵심 근거 및 본 아카이브 반영 지점 |",
        "| :--- | :--- | :--- |",
    ])
    for author, title, url, summary in HIERARCHY_REFERENCES:
        lines.append(f"| **{author}** | [{title}]({url}) | {summary} |")

    _write_text_atomic_if_changed(out_path, "\n".join(lines) + "\n", ignore_timestamp_line=True)
    return out_path


def generate_coverage_audit_markdown(  # ---- 18
    target_dir: Path,
    workspace_root: Path,
    items: list[CollectedItem],
    prompt_count: int,
    preserved_prompt_count: int,
    commits_by_repo: dict[str, list[dict[str, str]]],
    prev_stats: dict[str, int],
    include_global: bool = True,
    redaction_stats: dict[str, int] | None = None,
    trajectory_stats: tuple[int, int] = (0, 0),
    collected_sources: set[Path] | None = None,
    preserve_if_unchanged: bool = False,
) -> tuple[Path, list[str]]:
    """
    역할:
        워크스페이스 및 글로벌 AI 경로의 누락 여부(미분류 문서 0건 확인), Claude/Cursor TTL 보존 상태,
        직전 스냅샷 대비 단조 증가 불변식(Monotonicity Guard) 및 다계층 민감정보 정화 집계를 `COVERAGE_AUDIT.md`로 생성합니다.
    """
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    audit_path = target_dir / "COVERAGE_AUDIT.md"
    collected_resolved_nfc: set[str] = set()
    for it in items:
        if it.source_path:
            with contextlib.suppress(OSError, RuntimeError):
                collected_resolved_nfc.add(_nfc(str(Path(it.source_path).expanduser().resolve())))
    if collected_sources:
        for src in collected_sources:
            with contextlib.suppress(OSError, RuntimeError):
                collected_resolved_nfc.add(_nfc(str(src.resolve())))
    doc_exts = {".md", ".markdown", ".adoc", ".rst", ".org"}

    unclassified_docs: list[str] = []
    excluded_noise_docs = 0
    excluded_secret_files = 0

    roots_to_audit: list[Path] = [workspace_root]
    if workspace_root.resolve() == DEFAULT_WORKSPACE_DIR.resolve():
        sib = workspace_root.parent / "github-gardenning"
        if sib.is_dir():
            roots_to_audit.append(sib)

    for scan_root in roots_to_audit:
        for root_dir, dirnames, filenames in os.walk(scan_root):
            rpath = Path(root_dir)
            in_sample = "sample" in rpath.relative_to(scan_root).parts
            kept_dirs = []
            for d in sorted(dirnames, key=lambda s: (_nfc(s), s)):
                if (
                    d in EXCLUDED_DIR_NAMES
                    or d == "worktrees"
                    or d.endswith("-wt")
                    or d.startswith("cmake-build-")
                    or d.lower().endswith(".bak")
                    or ".bak." in d.lower()
                ):
                    continue
                if d in EXTERNAL_NOISE_DIRS or d in {"content_data", "local"} or (in_sample and d == "pages"):
                    excluded_noise_docs += 1
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames, key=lambda s: (_nfc(s), s)):
                fpath = rpath / fname
                if fpath.is_symlink():
                    continue
                if is_secret_or_blocked(fpath):
                    excluded_secret_files += 1
                    continue
                ext = fpath.suffix.lower()
                if ext not in doc_exts:
                    continue
                try:
                    resolved = fpath.resolve()
                    if resolved.stat().st_size == 0:
                        continue
                except (OSError, RuntimeError):
                    continue
                if _nfc(str(resolved)) not in collected_resolved_nfc:
                    try:
                        rel_disp = _nfc(fpath.relative_to(scan_root).as_posix())
                    except ValueError:
                        rel_disp = _nfc(str(fpath))
                    unclassified_docs.append(f"{scan_root.name}/{rel_disp}")

    # 단조 증가 불변식 (Monotonicity Check)
    warnings: list[str] = []
    cur_decisions = sum(1 for it in items if it.subcategory in DECISION_DIGEST_SUBCATS)
    cur_commits = sum(len(v) for v in commits_by_repo.values())
    prev_prompts = prev_stats.get("extracted_prompt_count", 0)
    prev_decisions = prev_stats.get("decision_digest_count", 0)
    prev_total = prev_stats.get("total_count", 0)

    if include_global and prev_prompts > 0 and prompt_count < prev_prompts:
        warnings.append(f"프롬프트 수 감소 감지: 이전 {prev_prompts:,}건 -> 현재 {prompt_count:,}건")
    if prev_decisions > 0 and cur_decisions < int(prev_decisions * 0.9):
        warnings.append(f"핵심 결정 문서 10% 이상 감소 감지: 이전 {prev_decisions:,}개 -> 현재 {cur_decisions:,}개")
    if unclassified_docs:
        warnings.append(f"미분류 문서 파일 {len(unclassified_docs)}건 발견 (확인 필요)")

    # Claude TTL 설정 상태 점검
    claude_ttl_status = "확인 안 함 (--no-global)"
    if include_global:
        cs_path = CLAUDE_HOME / "settings.json"
        if cs_path.is_file():
            try:
                cs_data = json.loads(cs_path.read_text(encoding="utf-8"))
                ttl_val = cs_data.get("cleanupPeriodDays")
                if ttl_val is None:
                    claude_ttl_status = "미설정 (Claude 기본 30일 자동 삭제 — 단, Append-only 병합으로 아카이브 영구 보존 활성)"
                else:
                    claude_ttl_status = f"`cleanupPeriodDays = {ttl_val}` (+ Append-only 영구 보존 활성)"
            except (OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError):
                claude_ttl_status = "파싱 불가 (+ Append-only 영구 보존 활성)"
        else:
            claude_ttl_status = "settings.json 없음"

    status_badge = "✅ PASS (누락·감소 경고 0건)" if not warnings else f"⚠️ WARN ({len(warnings)}건 확인 필요)"
    lines: list[str] = [
        "# 🛡️ 완전성 검증 & 누락 감사 리포트 (`COVERAGE_AUDIT`)",
        "",
        f"- **검증 일시**: `{now_str}`",
        f"- **종합 판정**: **{status_badge}**",
        f"- **Claude 세션 보존 정책**: {claude_ttl_status}",
        "",
        "## 1. 단조 증가 불변식 (Monotonicity Guard)",
        "",
        "| 지표 | 이전 스냅샷 | 현재 스냅샷 | 변화 | 판정 |",
        "| :--- | ---: | ---: | ---: | :---: |",
        f"| 총 수집 파일 | {prev_total:,} | {len(items):,} | {len(items) - prev_total:+,} | {'✅' if len(items) >= prev_total or prev_total == 0 else 'ℹ️'} |",
        f"| 핵심 결정·메모리·규칙·플랜 | {prev_decisions:,} | {cur_decisions:,} | {cur_decisions - prev_decisions:+,} | {'✅' if prev_decisions == 0 or cur_decisions >= int(prev_decisions * 0.9) else '⚠️'} |",
        f"| 영구 보존 프롬프트 (Append-only) | {prev_prompts:,} | {prompt_count:,} | {prompt_count - prev_prompts:+,} | {'✅' if not include_global or prev_prompts == 0 or prompt_count >= prev_prompts else '⚠️'} |",
        f"| 이전 아카이브에서 영구 승계된 프롬프트 | - | {preserved_prompt_count:,} | - | ✅ |",
        f"| 영구 보존 L4 세션 실행 궤적 (Append-only) | - | {trajectory_stats[0]:,}개 세션 ({trajectory_stats[1]:,} 스텝) | - | ✅ |",
        f"| 저장소 Git 커밋 이력 (수동+AI) | - | {cur_commits:,} ({len(commits_by_repo)}개 저장소) | - | ✅ |",
        "",
        "## 2. 워크스페이스 문서 커버리지 감사",
        "",
        f"- **의도적 제외 (시크릿/차단 파일)**: `{excluded_secret_files:,}개` (보안·저작권 불변식 유지)",
        f"- **의도적 제외 (노이즈·서적 실습·local 디렉터리 진입 차단)**: `{excluded_noise_docs:,}개` 폴더",
        f"- **미분류/잠재 누락 문서 (`.md/.adoc/.rst/.org`)**: **{len(unclassified_docs)}건**",
        "",
    ]

    if redaction_stats is not None:
        total_redacted = sum(redaction_stats.values())
        lines.extend([
            "## 3. 공개 대비 다계층 민감정보 · 법적위험 정화 감사 (Public Redaction Summary)",
            "",
            f"- **총 정화·치환 건수**: **{total_redacted:,}건** *(원본 파일은 무수정 보존, 수집본·프롬프트에만 적용)*",
            "",
        ])
        if redaction_stats:
            lines.extend([
                "| 필터 카테고리 | 치환 건수 |",
                "| :--- | ---: |",
            ])
            for r_cat, r_cnt in sorted(redaction_stats.items()):
                lines.append(f"| `{r_cat}` | {r_cnt:,} |")
            lines.append("")

    if warnings:
        lines.extend(["## ⚠️ 경고 목록", ""])
        for w in warnings:
            lines.append(f"- {w}")
        lines.append("")

    if unclassified_docs:
        lines.extend(["### 미분류 문서 상세 (상위 50건)", ""])
        for u in sorted(unclassified_docs)[:50]:
            lines.append(f"- `{u}`")
        lines.append("")

    new_audit_content = "\n".join(lines)
    if preserve_if_unchanged and audit_path.is_file() and not audit_path.is_symlink():
        try:
            existing_audit = audit_path.read_text(encoding="utf-8")
            norm_old = AUDIT_BASELINE_ROW_RE.sub(
                r"\1<PREV>\2<DELTA>\3",
                GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", existing_audit, count=1),
            )
            norm_new = AUDIT_BASELINE_ROW_RE.sub(
                r"\1<PREV>\2<DELTA>\3",
                GENERATED_TS_LINE_RE.sub(r"\1<TS>\2", new_audit_content, count=1),
            )
            if norm_old == norm_new:
                return audit_path, warnings
        except OSError:
            pass

    _write_text_atomic_if_changed(audit_path, new_audit_content, ignore_timestamp_line=True)
    return audit_path, warnings


def commit_local_git_snapshot(
    target_dir: Path,
    file_count: int,
    prompt_count: int,
    commit_count: int,
    push_remote: bool = False,
) -> bool:
    """
    역할:
        `--git-snapshot` 지정 시 중앙 저장소(`~/central-docs`)에 로컬 Git 저장소를 초기화하고
        변경 사항이 있을 때만 비대화형 스냅샷 커밋(`commit.gpgsign=false`)을 남깁니다.
        `push_remote=True`이고 `origin` 원격 저장소가 설정되어 있으면 원격 브랜치로 자동 push합니다.
        launchd 백그라운드 실행 시 사람 Touch ID 키가 절대 호출되지 않도록 로컬 설정을 격리합니다.
    """
    git_bin = shutil.which("git")
    if not git_bin:
        return False

    git_dir = target_dir / ".git"
    if not git_dir.exists():
        subprocess.run([git_bin, "-C", str(target_dir), "init", "-b", "main"], capture_output=True, text=True, check=False)
        subprocess.run([git_bin, "-C", str(target_dir), "config", "commit.gpgsign", "false"], capture_output=True, text=True, check=False)
        subprocess.run([git_bin, "-C", str(target_dir), "config", "user.name", "central-docs-snapshot"], capture_output=True, text=True, check=False)
        subprocess.run([git_bin, "-C", str(target_dir), "config", "user.email", "central-docs@local"], capture_output=True, text=True, check=False)

    gitignore_path = target_dir / ".gitignore"
    if not gitignore_path.exists():
        gitignore_path.write_text(".DS_Store\n._*\n", encoding="utf-8")

    subprocess.run([git_bin, "-C", str(target_dir), "add", "-A"], capture_output=True, text=True, check=False)
    st = subprocess.run([git_bin, "-C", str(target_dir), "status", "--porcelain"], capture_output=True, text=True, check=False)
    committed = False
    if st.stdout.strip():
        now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")
        msg = f"snapshot: {now_str} (files={file_count}, prompts={prompt_count}, git_commits={commit_count})"
        res = subprocess.run(
            [
                git_bin, "-C", str(target_dir),
                "-c", "commit.gpgsign=false",
                "-c", "user.name=central-docs-snapshot",
                "-c", "user.email=central-docs@local",
                "commit", "-m", msg,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        committed = res.returncode == 0

    if push_remote:
        remote_chk = subprocess.run(
            [git_bin, "-C", str(target_dir), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            check=False,
        )
        if remote_chk.returncode == 0 and remote_chk.stdout.strip():
            push_res = subprocess.run(
                [git_bin, "-C", str(target_dir), "push", "-u", "origin", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            if push_res.returncode == 0:
                print("☁️ 원격 백업 push 완료 (origin)")
            else:
                err_msg = (push_res.stderr or push_res.stdout).strip().splitlines()[:1]
                print(f"⚠️ 원격 push 실패 (로컬 스냅샷은 유지됨): {err_msg[0] if err_msg else 'unknown error'}")
        else:
            print("ℹ️ --git-push 생략: origin 원격 저장소가 아직 설정되지 않았습니다 (Private 원격 연결 권장).")

    return committed


def send_macos_notification(title: str, message: str) -> None:
    """
    역할:
        `--notify` 지정 시 경고·실패가 발생하면 macOS 알림 센터로 알림을 전송합니다.
    """
    if sys.platform != "darwin":
        return
    osascript = shutil.which("osascript")
    if not osascript:
        return
    safe_title = title.replace('"', "'")
    safe_msg = message.replace('"', "'")[:200]
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            [osascript, "-e", f'display notification "{safe_msg}" with title "{safe_title}"'],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )


def install_launchd_agent(
    interval_seconds: int = 10800, git_push: bool = False, notify: bool = False
) -> Path:  # ---- 19
    """
    역할:
        macOS 사용자 LaunchAgent(`~/Library/LaunchAgents/com.coralstay.central-docs.plist`)를 생성하고
        `launchctl bootstrap`으로 등록하여 무인 백그라운드 자동 수집을 활성화합니다.
        macOS 알림(`--notify`)은 기본 비활성화이며 명시적으로 요청한 경우에만 포함합니다.
    """
    if sys.platform != "darwin":
        raise RuntimeError("macOS(darwin) 환경에서만 --install-launchd를 지원합니다.")
    if interval_seconds < 60:
        raise ValueError(f"launchd 실행 주기(--launchd-interval)는 최소 60초 이상이어야 합니다: {interval_seconds}")

    LAUNCH_AGENTS_DIR.mkdir(parents=True, exist_ok=True)
    LAUNCHD_LOGS_DIR.mkdir(parents=True, exist_ok=True)

    home_str = str(Path.home())
    bin_shim = Path.home() / "githubs" / "bin" / "central-docs"
    exec_path = bin_shim if bin_shim.exists() else Path(__file__).resolve()

    prog_args = [str(exec_path), "--git-snapshot"]
    if notify:
        prog_args.append("--notify")
    if git_push:
        prog_args.append("--git-push")

    plist_data = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": prog_args,
        "StartInterval": int(interval_seconds),
        "RunAtLoad": True,
        "ProcessType": "Background",
        "StandardOutPath": str(LAUNCHD_LOGS_DIR / "central-docs.log"),
        "StandardErrorPath": str(LAUNCHD_LOGS_DIR / "central-docs.err.log"),
        "EnvironmentVariables": {
            "HOME": home_str,
            "LANG": "ko_KR.UTF-8",
            "LC_ALL": "ko_KR.UTF-8",
            "PYTHONUTF8": "1",
            "PATH": f"{home_str}/githubs/bin:{home_str}/.asdf/shims:/opt/homebrew/bin:/usr/bin:/bin",
        },
    }

    plist_path = LAUNCH_AGENTS_DIR / f"{LAUNCHD_LABEL}.plist"
    with plist_path.open("wb") as f:
        plistlib.dump(plist_data, f, sort_keys=True)

    uid = os.getuid()
    domain_target = f"gui/{uid}"
    service_target = f"{domain_target}/{LAUNCHD_LABEL}"
    launchctl = shutil.which("launchctl") or "/bin/launchctl"

    subprocess.run([launchctl, "bootout", service_target], capture_output=True, text=True, check=False)
    res = subprocess.run([launchctl, "bootstrap", domain_target, str(plist_path)], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"launchctl bootstrap 실패 (rc={res.returncode}): {detail}")

    print(f"✅ macOS launchd 에이전트 설치 완료: {plist_path}")
    print(f"   • 라벨      : {LAUNCHD_LABEL} ({domain_target})")
    print(f"   • 실행 주기 : {interval_seconds:,}초 ({interval_seconds / 3600:.1f}시간) + 로그인 시 즉시 1회(RunAtLoad)")
    print(f"   • 실행 명령 : {' '.join(prog_args)}")
    print(f"   • 로그 파일 : {LAUNCHD_LOGS_DIR / 'central-docs.log'}")
    return plist_path


def uninstall_launchd_agent() -> bool:
    """
    역할:
        등록된 macOS LaunchAgent를 `launchctl bootout`으로 해제하고 plist 파일을 삭제합니다.
    """
    if sys.platform != "darwin":
        raise RuntimeError("macOS(darwin) 환경에서만 --uninstall-launchd를 지원합니다.")

    uid = os.getuid()
    service_target = f"gui/{uid}/{LAUNCHD_LABEL}"
    launchctl = shutil.which("launchctl") or "/bin/launchctl"
    subprocess.run([launchctl, "bootout", service_target], capture_output=True, text=True, check=False)

    plist_path = LAUNCH_AGENTS_DIR / f"{LAUNCHD_LABEL}.plist"
    if plist_path.is_file():
        plist_path.unlink()
        print(f"🗑️ macOS launchd 에이전트 해제 및 plist 삭제 완료: {plist_path}")
        return True

    print(f"ℹ️ 등록된 plist 파일이 없습니다: {plist_path}")
    return False


def print_launchd_status() -> int:
    """
    역할:
        macOS LaunchAgent plist 설정, `launchctl print` 활성 상태 및 최근 로그 요약을 출력합니다.
    반환값:
        int: 활성 상태이면 0, 미설치/비활성이면 1
    """
    if sys.platform != "darwin":
        print("⚠️ macOS(darwin) 환경에서만 --launchd-status를 지원합니다.")
        return 1

    plist_path = LAUNCH_AGENTS_DIR / f"{LAUNCHD_LABEL}.plist"
    print(f"📋 LaunchAgent 상태 점검 ({LAUNCHD_LABEL})")
    if not plist_path.is_file():
        print(f"  • plist 파일 : ❌ 미설치 ({plist_path})")
        return 1

    print(f"  • plist 파일 : ✅ 존재 ({plist_path})")
    with contextlib.suppress(OSError, ValueError, plistlib.InvalidFileException), plist_path.open("rb") as f:
        pdata = plistlib.load(f)
        interval = pdata.get("StartInterval", "unknown")
        pargs = " ".join(str(x) for x in pdata.get("ProgramArguments", []))
        print(f"  • 실행 주기  : {interval}초 | RunAtLoad={pdata.get('RunAtLoad', False)}")
        print(f"  • 실행 명령  : {pargs}")

    uid = os.getuid()
    service_target = f"gui/{uid}/{LAUNCHD_LABEL}"
    launchctl = shutil.which("launchctl") or "/bin/launchctl"
    res = subprocess.run([launchctl, "print", service_target], capture_output=True, text=True, check=False)
    if res.returncode == 0:
        state_line = next((ln.strip() for ln in res.stdout.splitlines() if "state =" in ln), "loaded")
        exit_line = next((ln.strip() for ln in res.stdout.splitlines() if "last exit code =" in ln), "")
        runs_line = next((ln.strip() for ln in res.stdout.splitlines() if "runs =" in ln), "")
        extra = " | ".join(x for x in (state_line, runs_line, exit_line) if x)
        print(f"  • launchctl  : ✅ 활성 ({extra})")
    else:
        print(f"  • launchctl  : ⚠️ 미로드 ({service_target})")

    stdout_log = LAUNCHD_LOGS_DIR / "central-docs.log"
    stderr_log = LAUNCHD_LOGS_DIR / "central-docs.err.log"
    if stdout_log.is_file():
        tail = stdout_log.read_text(encoding="utf-8", errors="replace").splitlines()[-3:]
        print(f"  • stdout 로그: {stdout_log} ({format_size(stdout_log.stat().st_size)})")
        for ln in tail:
            print(f"      {ln}")
    if stderr_log.is_file():
        err_size = stderr_log.stat().st_size
        print(f"  • stderr 로그: {stderr_log} ({format_size(err_size)})")

    return 0 if res.returncode == 0 else 1


def generate_index_markdown(
    target_dir: Path,
    workspace_root: Path,
    items: list[CollectedItem],
    prompt_count: int = 0,
    include_global: bool = True,
    trajectory_stats: tuple[int, int] = (0, 0),
) -> Path:
    """
    역할:
        수집된 모든 파일의 관점별·프로젝트별 분포 표와 클릭 가능한 원본/사본 `file://` 링크를 담은
        통합 목차 파일(`INDEX.md`)을 생성합니다.
    매개변수:
        target_dir (Path)          : 중앙 수집 폴더 경로
        workspace_root (Path)      : 스캔한 워크스페이스 루트 경로
        items (list[CollectedItem]): 수집된 전체 파일 메타데이터 리스트
        prompt_count (int)         : 전수 추출된 고유 프롬프트 건수
        include_global (bool)      : 글로벌 스캔 및 프롬프트 아카이브 생성 여부
    반환값:
        Path: 생성된 `INDEX.md` 파일의 경로
    """
    now_str = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    index_path = target_dir / "INDEX.md"
    md_total = sum(1 for i in items if i.extension == ".md")
    non_md_total = len(items) - md_total
    global_desc = "`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`" if include_global else "제외됨 (`--no-global`)"

    lines: list[str] = [
        "# 🗂️ 소프트웨어 엔지니어링 & AI 에이전트 중앙 지식/결정/프롬프트 저장소",
        "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **스캔 워크스페이스**: `{_mask_home_username(str(workspace_root))}`",
        f"- **글로벌 스캔 경로**: {global_desc}",
        f"- **중앙 수집 폴더**: `{_mask_home_username(str(target_dir))}`",
        f"- **총 수집 파일 수**: **{len(items):,}개** (마크다운 `{md_total:,}개` / 비-MD 설정·스크립트·로그 `{non_md_total:,}개`)",
        f"- **전수 추출된 고유 프롬프트**: **{prompt_count:,}건**",
        "",
    ]

    lines.extend([
        "## 🧭 프롬프트 계층 · 저장소별 결정사항 · 완전성 감사 바로가기",
        "",
        f"- 🏛️ **[프롬프트 · 컨텍스트 5계층 디렉터리 (`prompt-hierarchy/`)]({_to_file_uri(target_dir / 'prompt-hierarchy')})** · [요약 인덱스 (`PROMPT_HIERARCHY.md`)]({_to_file_uri(target_dir / 'PROMPT_HIERARCHY.md')})",
        f"- 📚 **[Chip Huyen & 논문 레퍼런스 디렉터리 (`references/`)]({_to_file_uri(target_dir / 'references')})**",
        f"- 📑 **[저장소별 결정사항 통합 인덱스 (`DECISIONS_INDEX.md`)]({_to_file_uri(target_dir / 'DECISIONS_INDEX.md')})**",
        f"- 🛡️ **[완전성 검증 & 누락 감사 리포트 (`COVERAGE_AUDIT.md`)]({_to_file_uri(target_dir / 'COVERAGE_AUDIT.md')})**",
        f"- 📂 **[저장소별 L0~L4 분류 폴더 (`by-repo/`)]({_to_file_uri(target_dir / 'by-repo')})** — `00-L0-system-policy` ~ `04-L4-execution-trace` (프롬프트·Git 커밋 포함)",
        "",
    ])

    if include_global:
        lines.extend([
            "## ⚡ 프롬프트 · L4 세션 실행 궤적 통합 아카이브 바로가기",
            "",
            f"- 🔎 **[L4 AI 세션 실행 궤적 아카이브 (`trajectories/README.md`)]({_to_file_uri(target_dir / 'trajectories' / 'README.md')})** — **{trajectory_stats[0]:,}개** 주 세션 (`{trajectory_stats[1]:,}` 스텝: 사용자 입력 + 에이전트 응답·생성 프롬프트 전문 + 도구 실행 기록)",
            f"- 💬 **[Claude · Antigravity 공개 프롬프트 쇼케이스 (`prompts/README.md`)]({_to_file_uri(target_dir / 'prompts' / 'README.md')})** — 400 KB 이하 월·파트별 분할 마크다운 + 정화 Raw JSONL",
            f"- 🕒 **[전체 AI 프롬프트 시계열 통합본 열기]({_to_file_uri(target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md')})**",
            f"- 🤖 **[Claude Code 프로젝트별 프롬프트 모음 열기]({_to_file_uri(target_dir / 'prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md')})**",
            f"- 🚀 **[Antigravity & Gemini 세션별 프롬프트 모음 열기]({_to_file_uri(target_dir / 'prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md')})**",
            f"- 🧭 **[Codex & Cursor 프롬프트 모음 열기]({_to_file_uri(target_dir / 'prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md')})**",
            f"- 🧠 **[Codex 메모리·목표 아카이브 열기]({_to_file_uri(target_dir / 'decision__EXTRACTED__CODEX_MEMORIES_GOALS.md')})**",
            f"- 🧾 **[프롬프트 정규화 데이터셋 (JSONL)]({_to_file_uri(target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl')})**",
            "",
        ])

    lines.extend([
        "## 📊 1. 관점별(Category) 수집 요약",
        "",
        "| 관점 코드 | 관점 명칭 | 설명 | 파일 수 |",
        "| :--- | :--- | :--- | ---: |",
    ])

    for cat_key, (cat_title, cat_desc) in CATEGORY_META.items():
        count = sum(1 for i in items if i.category == cat_key)
        lines.append(f"| `{cat_key}` | [{cat_title}](#cat-{cat_key}) | {cat_desc} | **{count}개** |")

    # 프로젝트별 분포 표
    lines.extend([
        "",
        "## 📦 2. 프로젝트 / 출처별 분포",
        "",
        "| 프로젝트 / 출처 | 의사결정 (`decision`) | 프롬프트 (`prompt`) | 에이전트 (`agent`) | 스킬/훅 (`skill`) | 설계/구현 (`design`) | 운영/보안 (`ops-sec`) | 합계 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])

    for proj in sorted({i.project for i in items}):
        p_items = [i for i in items if i.project == proj]
        by_cat = {cat: sum(1 for i in p_items if i.category == cat) for cat in CATEGORY_META}
        lines.append(
            f"| **{_escape_md_table(proj)}** | {by_cat['decision']} | {by_cat['prompt']} | {by_cat['agent']} "
            f"| {by_cat['skill']} | {by_cat['design']} | {by_cat['ops-sec']} | **{len(p_items)}** |"
        )

    # 관점별 상세 파일 테이블
    lines.extend([
        "",
        "---",
        "",
        "## 🔍 3. 관점별 상세 파일 목록 및 추출 원본 위치",
        "",
        "> **파일명 규칙**: `{관점코드}__{출처_상대경로_슬러그}` 형태로 단일 폴더에 평탄(flat)하게 저장됩니다.",
        "> **추출된 원본 경로**를 클릭하면 실제 프로젝트의 원본 파일이 열리고, **수집된 플랫 파일명**을 클릭하면 중앙 저장소 사본이 열립니다.",
        "",
    ])

    for cat_key, (cat_title, cat_desc) in CATEGORY_META.items():
        cat_items = sorted(
            [i for i in items if i.category == cat_key],
            key=lambda x: (x.project, x.display_rel_path),
        )
        lines.extend([
            f"<a id=\"cat-{cat_key}\"></a>",
            f"### {cat_title} ({len(cat_items)}개)",
            f"_{cat_desc}_",
            "",
        ])
        if not cat_items:
            lines.append("- _수집된 파일이 없습니다._\n")
            continue

        lines.extend([
            "| 프로젝트/출처 | 세부 분류 | 추출된 원본 경로 (Source) | 수집된 플랫 파일명 (Collected) | 형식 | 크기 | 수정일 |",
            "| :--- | :--- | :--- | :--- | :--- | ---: | :--- |",
        ])
        for item in cat_items:
            ext_label = item.extension or "script"
            safe_disp = _escape_md_table(item.display_rel_path)
            safe_flat = _escape_md_table(item.flat_filename)
            lines.append(
                f"| `{_escape_md_table(item.project)}` | `{item.subcategory}` | "
                f"[`{safe_disp}`]({_to_file_uri(item.source_path)}) | "
                f"[`{safe_flat}`]({_to_file_uri(target_dir / item.flat_filename)}) | "
                f"`{ext_label}` | {format_size(item.size_bytes)} | {item.modified_at} |"
            )
        lines.append("")

    _write_text_atomic_if_changed(index_path, "\n".join(lines), ignore_timestamp_line=True)

    readme_lines: list[str] = [
        "# 🗂️ central-docs — 소프트웨어 엔지니어링 · 의사결정 · 프롬프트 중앙 아카이브",
        "",
        "[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](./LICENSE)",
        "",
        "`coralstay` 워크스페이스의 전 저장소 아키텍처·의사결정(ADR/Task/Dead-end)·에이전트 규칙·스킬과 멀티 에이전트(Claude Code · Antigravity · Codex · Cursor) 실행 중 축적된 프롬프트 코퍼스, 그리고 보유 도서·논문 234건의 공인 서지(`ISBN-13` · `DOI` · `arXiv`) 검증 대장을 단일 계층 구조(`L0`~`L4`)로 통합 보존하는 공개 아카이브입니다. ([`central-docs-collector`](https://github.com/coralstay/central-docs-collector)가 자동 생성·정화)",
        "",
        f"- **최종 스냅샷**: `{now_str}`",
        f"- **수집 자산 수**: **{len(items):,}개** (마크다운 `{md_total:,}개` / 설정·스크립트·데이터셋 `{non_md_total:,}개`)",
        f"- **영구 보존 프롬프트**: **{prompt_count:,}건** (원본 30일 TTL 만료분 Append-only 승계 포함)",
        "",
        "## 🧭 핵심 진입점 (GitHub 상대 경로 바로가기)",
        "",
        "| 구분 | 파일 / 디렉터리 | 역할 및 수록 내용 |",
        "| :--- | :--- | :--- |",
        "| **전체 파일 색인** | [`INDEX.md`](./INDEX.md) | 6대 관점별·프로젝트별 전체 수집 파일 목록 및 해시 색인 |",
        "| **프롬프트 5계층 헌장** | [`PROMPT_HIERARCHY.md`](./PROMPT_HIERARCHY.md) · [`prompt-hierarchy/`](./prompt-hierarchy/) | `L0(헌법) > L1(저장소 맥락) > L2(스킬·훅) > L3(작업 의도) > L4(실행 흔적)` 5계층 분류 체계 |",
        "| **의사결정 통합 색인** | [`DECISIONS_INDEX.md`](./DECISIONS_INDEX.md) · [`by-repo/`](./by-repo/) | 저장소별 아키텍처 결정(ADR), 백로그 카드, 마찰(Friction)·Dead-end 및 서명 커밋 로그 |",
        "| **보유 서재 234권 대장** | [`references/verified-library-catalog.md`](./references/verified-library-catalog.md) | 보유 도서 211권(`ISBN-13` 체크섬 100% 검증 + 판권지 실물 Vision OCR 206권) · 논문 13편(`DOI`/`arXiv`) · 전자책 10종 구매·소장 추정 대장 |",
        "| **핵심 문헌 읽기 노트** | [`references/README.md`](./references/README.md) | Chip Huyen *AI Engineering*(2025) 및 프롬프트 계층 설계 논문 9편 한국어 읽기 노트 (원문 PDF 미포함) |",
        "| **완전성 · 정화 감사** | [`COVERAGE_AUDIT.md`](./COVERAGE_AUDIT.md) | 워크스페이스 전수 분류 누락 `0건` 검증 및 다계층 민감정보·개인정보 정화(Redaction) 통계 |",
    ]
    if include_global:
        readme_lines.extend([
            f"| **L4 세션 실행 궤적** | [`trajectories/README.md`](./trajectories/README.md) · [`trajectories/data/`](./trajectories/data/) | **Antigravity · Claude Code 주 세션 {trajectory_stats[0]:,}개** ({trajectory_stats[1]:,} 스텝) — 사용자 입력 · 에이전트 응답/생성 프롬프트 전문 · 도구 실행 기록 (400 KB 분할 MD + JSONL) |",
            "| **프롬프트 공개 쇼케이스** | [`prompts/README.md`](./prompts/README.md) · [`prompts/data/claude-and-antigravity.jsonl`](./prompts/data/claude-and-antigravity.jsonl) | **Claude Code · Antigravity 전체 프롬프트** — GitHub 웹 즉시 렌더링용 400 KB 이하 월별 분할 마크다운 + 정화 Raw JSONL |",
            "| **프롬프트 시계열 Record** | [`prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md`](./prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md) | 도구·프로젝트 횡단 전체 사용자 프롬프트 단일 통합본 |",
            "| **정규화 데이터셋** | [`prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl`](./prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl) | 정화 완료된 전체 프롬프트 정규화 JSONL 데이터셋 |",
        ])
    readme_lines.extend([
        "",
        "## 📊 6대 수집 관점 요약",
        "",
        "| 관점 코드 | 관점 명칭 | 설명 | 파일 수 |",
        "| :--- | :--- | :--- | ---: |",
    ])
    for cat_key, (cat_title, cat_desc) in CATEGORY_META.items():
        count = sum(1 for i in items if i.category == cat_key)
        readme_lines.append(f"| `{cat_key}` | {cat_title} | {cat_desc} | **{count:,}개** |")
    readme_lines.extend([
        "",
        "## 🛡️ 공개 정화(Redaction) 및 저작권 원칙",
        "",
        "- **개인정보 · 시크릿 제로(Zero-Leak)**: 수집 과정에서 개인키·API 토큰·비공개 클라우드 링크·주민등록번호·연락처·증명서 번호·개인 이메일·로컬 호스트 계정명·사설 IP/MAC/VM 식별자·제3자 실명 및 비공개 기관명은 다계층 필터를 통해 자동 마스킹됩니다.",
        "- **저작권 준수(Zero-Copyright-Leak)**: 도서·논문 원문 PDF/HTML 및 서적 목차 덤프는 수집에서 원천 차단되며, 공식 서지 식별자(`ISBN-13`·`DOI`·`arXiv`)와 직접 작성한 요약 노트만 수록합니다.",
        "- **라이선스**: [`AGPL-3.0-only`](./LICENSE)",
        "",
    ])
    _write_text_atomic_if_changed(target_dir / "README.md", "\n".join(readme_lines), ignore_timestamp_line=True)

    src_license = Path(__file__).resolve().parent / "LICENSE"
    dst_license = target_dir / "LICENSE"
    if src_license.is_file() and not dst_license.is_file():
        _copy_file_atomic_if_changed(src_license, dst_license)

    return index_path


# ==============================================================================
# [섹션 7] 메인 수집 파이프라인 및 CLI (MAIN PIPELINE & CLI)
# ==============================================================================

def _validate_target_dir(workspace_root: Path, target_dir: Path) -> None:
    """
    역할:
        타겟 디렉터리가 워크스페이스 자체, 워크스페이스 하위 폴더, 또는 워크스페이스의 상위 폴더(홈/루트)로
        잘못 지정되어 원본 파일 삭제 또는 재귀 중복 수집이 발생하는 것을 원천 차단합니다.
    매개변수:
        workspace_root (Path): 스캔 워크스페이스 루트 경로
        target_dir (Path)    : 수집 대상 중앙 폴더 경로
    반환값:
        None (위험한 경로일 경우 `ValueError` 발생)
    """
    ws_res = workspace_root.resolve()
    tg_res = target_dir.resolve()
    home_res = Path.home().resolve()

    if tg_res in {ws_res, home_res, Path("/")}:  # ---- 20
        raise ValueError(f"안전 가드레일: 타겟 폴더('{tg_res}')는 워크스페이스나 홈/루트 디렉터리 자체일 수 없습니다.")
    if ws_res.is_relative_to(tg_res):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{tg_res}')가 워크스페이스('{ws_res}')의 상위 폴더일 수 없습니다.")
    if tg_res.is_relative_to(ws_res):
        raise ValueError(f"안전 가드레일: 타겟 폴더('{tg_res}')는 워크스페이스('{ws_res}') 외부(형제 경로 등)에 위치해야 합니다.")


def _clean_previous_managed_files(
    target_dir: Path,
    manifest_path: Path,
    clean_all: bool,
    keep_flat_names: set[str] | None = None,
    keep_top_names: set[str] | None = None,
    prev_managed_flat_names: set[str] | None = None,
    include_global: bool = True,
) -> None:
    """
    역할:
        수집 전 전체 정리(레거시 단독 호출) 또는 수집 후 잔여 관리 파일 정리를 수행합니다.
        `keep_flat_names`가 주어지면 이번 실행의 활성 산출물은 보존(불필요한 삭제·재기록 방지)하고
        더 이상 수집되지 않는 이전 평탄 파일·고아 `{category}__*` 파일·임시 파일·깨진 심볼릭 링크만 정리합니다.
    매개변수:
        target_dir (Path)                   : 중앙 수집 폴더 경로
        manifest_path (Path)                : 이전 `MANIFEST.json` 파일 경로
        clean_all (bool)                    : True이면 보호 목록 외 미관리 파일도 함께 삭제
        keep_flat_names (set[str] | None)   : 보존할 활성 평탄 파일명 집합 (None이면 레거시 사전 정리)
        keep_top_names (set[str] | None)    : 보존할 최상위 관리 항목명 집합
        prev_managed_flat_names (set[str] | None): 직전 MANIFEST에서 읽어 둔 이전 평탄 파일명 집합
        include_global (bool)               : False이면 `prompts/`, `trajectories/` 잔여 폴더를 정리
    반환값:
        None
    """
    prefixes = tuple(f"{cat}__" for cat in CATEGORY_META)  # ---- 21

    if keep_flat_names is None:
        for managed_dir in ("by-repo", "prompt-hierarchy", "prompts", "trajectories"):
            mdir = target_dir / managed_dir
            if mdir.is_symlink() or mdir.is_file():
                mdir.unlink()
            elif mdir.is_dir():
                shutil.rmtree(mdir)
        ref_dir = target_dir / "references"
        if ref_dir.is_dir() and not ref_dir.is_symlink():
            for ref_managed in ("README.md", "chip-huyen-ai-engineering.md", "prompt-hierarchy-papers.md", "verified-library-catalog.md"):
                rf = ref_dir / ref_managed
                if rf.is_symlink() or rf.is_file():
                    rf.unlink()
        for managed_md in ("README.md", "DECISIONS_INDEX.md", "PROMPT_HIERARCHY.md", "COVERAGE_AUDIT.md"):
            mf = target_dir / managed_md
            if mf.is_symlink() or mf.is_file():
                mf.unlink()

        if clean_all:
            for existing in target_dir.iterdir():
                if existing.name in {".git", ".gitignore", "LICENSE", "references"}:
                    continue
                if existing.is_symlink() or existing.is_file():
                    existing.unlink()
                elif existing.is_dir():
                    shutil.rmtree(existing)
            return

        if manifest_path.is_file():
            with contextlib.suppress(OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError):
                prev_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                for prev_item in prev_data.get("items", []):
                    fname = prev_item.get("flat_filename", "")
                    if not fname:
                        continue
                    old_file = target_dir / fname
                    if old_file.is_symlink() or old_file.is_file():
                        old_file.unlink()
                return

        for existing in target_dir.iterdir():
            if (existing.is_symlink() or existing.is_file()) and existing.name.startswith(prefixes):
                existing.unlink()
        return

    # 수집 후 비활성 잔여물만 선별 정리 (동일 내용 파일 보존)
    if not include_global:
        for gdir_name in ("prompts", "trajectories"):
            gdir = target_dir / gdir_name
            if gdir.is_symlink() or gdir.is_file():
                with contextlib.suppress(OSError):
                    gdir.unlink()
            elif gdir.is_dir():
                with contextlib.suppress(OSError):
                    shutil.rmtree(gdir)

    active_flat_nfc = {_nfc(fn) for fn in keep_flat_names}
    prev_flat_nfc = {_nfc(fn) for fn in (prev_managed_flat_names or set())}
    protected_top = {
        ".git", ".gitignore", "LICENSE", "references",
        "INDEX.md", "README.md", "MANIFEST.json",
        "DECISIONS_INDEX.md", "PROMPT_HIERARCHY.md", "COVERAGE_AUDIT.md",
        "by-repo", "prompt-hierarchy",
    } | ({_nfc(n) for n in keep_top_names} if keep_top_names else set())
    if include_global:
        protected_top |= {"prompts", "trajectories"}

    for existing in list(target_dir.iterdir()):
        ename_nfc = _nfc(existing.name)
        if existing.name.startswith(".cdc_tmp_") and existing.name.endswith(".tmp"):
            with contextlib.suppress(OSError):
                existing.unlink()
            continue

        if clean_all:
            if ename_nfc in protected_top or ename_nfc in active_flat_nfc:
                continue
            with contextlib.suppress(OSError):
                if existing.is_symlink() or existing.is_file():
                    existing.unlink()
                elif existing.is_dir():
                    shutil.rmtree(existing)
            continue

        if ename_nfc in active_flat_nfc:
            continue
        if (existing.is_symlink() or existing.is_file()) and (
            ename_nfc in prev_flat_nfc or ename_nfc.startswith(prefixes)
        ):
            with contextlib.suppress(OSError):
                existing.unlink()


def collect_all(  # ---- 22
    workspace_root: Path,
    target_dir: Path,
    include_global: bool = True,
    include_tasks: bool = True,
    clean_all: bool = False,
    git_snapshot: bool = False,
    git_push: bool = False,
    notify: bool = False,
    sanitize: bool = True,
) -> tuple[list[CollectedItem], int, Path, Path]:
    """
    역할:
        타겟 경로 안전 검증, 워크스페이스 및 글로벌 AI 경로 스캔, 평탄화 파일 복사(다계층 정화 포함),
        프롬프트 전수 추출, `INDEX.md` 및 `MANIFEST.json` 생성을 일괄 수행하는 핵심 파이프라인 함수입니다.
    매개변수:
        workspace_root (Path): 스캔할 워크스페이스 루트 경로 (예: ~/githubs)
        target_dir (Path)    : 수집 파일을 저장할 중앙 폴더 경로 (예: ~/central-docs)
        include_global (bool): 글로벌 경로(`~/.claude`, `~/.gemini`) 스캔 및 프롬프트 추출 포함 여부
        include_tasks (bool) : `backlog/tasks/*.md` 및 완료 태스크 포함 수집 여부 (기본값 True)
        clean_all (bool)     : 수집 전 타겟 폴더 전체 초기화 여부
    반환값:
        tuple[list[CollectedItem], int, Path, Path]:
            `(수집된_아이템_리스트, 추출된_고유_프롬프트_수, INDEX_경로, MANIFEST_경로)`
    """
    _validate_target_dir(workspace_root, target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    for managed_dir_name in ("by-repo", "prompt-hierarchy", "prompts", "trajectories", "references"):
        mdir = target_dir / managed_dir_name
        if mdir.is_symlink() or mdir.is_file():
            with contextlib.suppress(OSError):
                mdir.unlink()

    manifest_path = target_dir / "MANIFEST.json"
    custom_rules = load_custom_redaction_rules() if sanitize else []
    redaction_stats: dict[str, int] = {}
    prev_m: dict[str, object] | None = None
    prev_stats: dict[str, int] = {}
    prev_managed_flat_names: set[str] = set()
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            loaded_m = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded_m, dict):
                prev_m = loaded_m
                for prev_item in loaded_m.get("items", []):
                    if isinstance(prev_item, dict) and prev_item.get("flat_filename"):
                        prev_managed_flat_names.add(str(prev_item["flat_filename"]))
                if not clean_all:
                    prev_stats = {
                        "total_count": int(loaded_m.get("total_count", 0)),
                        "extracted_prompt_count": int(loaded_m.get("extracted_prompt_count", 0)),
                        "decision_digest_count": int(loaded_m.get("decision_digest_count", 0)),
                    }
        except (OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError):
            prev_m = None
            prev_stats = {}

    existing_prompts: list[PromptRecord] = (
        load_existing_prompt_records(target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl")
        if (include_global and not clean_all)
        else []
    )
    existing_trajectories: dict[str, list[TrajectoryEvent]] = (
        load_existing_trajectory_events(target_dir / "trajectories" / "data")
        if (include_global and not clean_all)
        else {}
    )

    raw_candidates = scan_workspace(workspace_root, include_tasks=include_tasks)
    if include_global:
        raw_candidates.extend(scan_global_ai_dirs())
    raw_candidates.sort(key=lambda item: (item[4], _nfc(item[5]), _nfc(str(item[0]))))

    seen_sources: set[Path] = set()
    used_flat_names: set[str] = set()
    collected_items: list[CollectedItem] = []

    for src_path, category, subcategory, project, origin_scope, display_rel_path in raw_candidates:
        try:
            resolved = src_path.resolve()
            if resolved in seen_sources or not resolved.is_file():
                continue
            stat = resolved.stat()
        except (OSError, RuntimeError):
            continue

        if stat.st_size == 0:
            continue

        safe_disp_rel = _mask_home_username(_nfc(display_rel_path)) if sanitize else _nfc(display_rel_path)
        flat_name = build_flat_filename(category, origin_scope, safe_disp_rel)
        if flat_name in used_flat_names:
            ext = Path(flat_name).suffix
            stem = flat_name[: len(flat_name) - len(ext)] if ext else flat_name
            max_ext_bytes = max(0, MAX_FLAT_FILENAME_BYTES - 24)
            safe_ext = ext if len(ext.encode("utf-8")) <= max_ext_bytes else ""
            attempt = 0
            while flat_name in used_flat_names:
                hash_input = (
                    f"{origin_scope}:{safe_disp_rel}"
                    if attempt == 0
                    else f"{origin_scope}:{safe_disp_rel}:{resolved.name}:{attempt}"
                )
                short_hash = hashlib.sha1(hash_input.encode("utf-8")).hexdigest()[:6]
                suffix = f"__{short_hash}{safe_ext}"
                max_stem_bytes = max(0, MAX_FLAT_FILENAME_BYTES - len(suffix.encode("utf-8")))
                safe_stem = stem.encode("utf-8")[:max_stem_bytes].decode("utf-8", errors="ignore").rstrip("_- ")
                flat_name = f"{safe_stem}{suffix}"
                attempt += 1

        dest_path = target_dir / flat_name
        try:
            if resolved != dest_path.resolve():
                if sanitize:
                    sanitize_collected_file(
                        resolved,
                        dest_path,
                        custom_rules=custom_rules,
                        stats=redaction_stats,
                        is_self_script=(subcategory == "collector-script"),
                    )
                else:
                    _copy_file_atomic_if_changed(resolved, dest_path)

            dest_stat = dest_path.stat()
            dest_sha = compute_sha256(dest_path)
        except OSError:
            continue

        seen_sources.add(resolved)
        used_flat_names.add(flat_name)
        safe_src_str = _mask_home_username(_nfc(str(resolved))) if sanitize else _nfc(str(resolved))
        safe_proj_str = _mask_home_username(_nfc(project)) if sanitize else _nfc(project)

        collected_items.append(
            CollectedItem(
                category=category,
                subcategory=subcategory,
                project=safe_proj_str,
                origin_scope=origin_scope,
                source_path=safe_src_str,
                display_rel_path=safe_disp_rel,
                flat_filename=flat_name,
                extension=resolved.suffix.lower(),
                size_bytes=dest_stat.st_size,
                modified_at=datetime.fromtimestamp(stat.st_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M"),
                sha256=dest_sha,
                hierarchy_layer=classify_hierarchy_layer(category, subcategory, safe_disp_rel),
            )
        )

    # 글로벌 프롬프트 전수 추출 (Append-only 영구 보존) 및 Codex 메모리/목표 아카이브 생성
    prompt_records: list[PromptRecord] = []
    preserved_prompt_count = 0
    if include_global:
        collected_items.extend(
            write_codex_memories_goals_archive(
                target_dir, sanitize=sanitize, custom_rules=custom_rules, redaction_stats=redaction_stats
            )
        )
        live_prompts = extract_all_prompt_records()
        if sanitize:
            for rec in live_prompts:
                rec.prompt_text = sanitize_public_text(rec.prompt_text, custom_rules=custom_rules, stats=redaction_stats)
                rec.project = _mask_home_username(rec.project)
                rec.source_path = _mask_home_username(rec.source_path)
            for rec in existing_prompts:
                rec.prompt_text = sanitize_public_text(rec.prompt_text, custom_rules=custom_rules, stats=redaction_stats)
                rec.project = _mask_home_username(rec.project)
                rec.source_path = _mask_home_username(rec.source_path)
        prompt_records = _merge_prompt_records(live_prompts, existing_prompts)
        preserved_prompt_count = max(0, len(prompt_records) - len(live_prompts))
        collected_items.extend(write_extracted_prompt_archives(target_dir, prompt_records))
        write_public_prompts_showcase(target_dir, prompt_records)

    for it in collected_items:
        if not it.hierarchy_layer:
            it.hierarchy_layer = classify_hierarchy_layer(it.category, it.subcategory, it.display_rel_path)

    # 카테고리 우선순위 -> 프로젝트 -> 상대경로 순 정렬
    cat_order = {k: idx for idx, k in enumerate(CATEGORY_META.keys())}
    collected_items.sort(key=lambda x: (cat_order.get(x.category, 99), x.project, x.display_rel_path, x.flat_filename))

    # 워크스페이스 Git 저장소 커밋 이력 추출 (수동 + AI 커밋)
    commits_by_repo = extract_git_commit_logs(workspace_root)
    if sanitize:
        for clist in commits_by_repo.values():
            for cm in clist:
                cm["author"] = sanitize_public_text(cm["author"], custom_rules=custom_rules, stats=redaction_stats)
                cm["subject"] = sanitize_public_text(cm["subject"], custom_rules=custom_rules, stats=redaction_stats)
                cm["trailers"] = sanitize_public_text(cm["trailers"], custom_rules=custom_rules, stats=redaction_stats)
                cm["repo_path"] = _mask_home_username(cm["repo_path"])

    # L4 세션 실행 궤적 전수 추출 (Append-only + 공개 정화) 및 trajectories/ 생성
    trajectory_sessions: dict[str, list[TrajectoryEvent]] = {}
    repo_trajectories: dict[str, list[dict[str, object]]] = {}
    trajectory_stats: tuple[int, int] = (0, 0)
    if include_global:
        live_trajectories = extract_all_trajectory_events()
        if sanitize:
            for ev_list in live_trajectories.values():
                for ev in ev_list:
                    ev.content = sanitize_public_text(ev.content, custom_rules=custom_rules, stats=redaction_stats)
                    ev.project = _mask_home_username(ev.project)
                    ev.source_path = _mask_home_username(ev.source_path)
            for ev_list in existing_trajectories.values():
                for ev in ev_list:
                    ev.content = sanitize_public_text(ev.content, custom_rules=custom_rules, stats=redaction_stats)
                    ev.project = _mask_home_username(ev.project)
                    ev.source_path = _mask_home_username(ev.source_path)
        trajectory_sessions = dict(live_trajectories)
        for sid, old_evs in existing_trajectories.items():
            if not old_evs:
                continue
            if sid not in trajectory_sessions:
                trajectory_sessions[sid] = old_evs
            elif len(old_evs) > len(trajectory_sessions[sid]):
                merged_evs: dict[tuple[int, str, str, str, str], TrajectoryEvent] = {}
                for ev in old_evs:
                    merged_evs[(ev.step_index, ev.role, ev.tool_name, ev.timestamp_iso, ev.content)] = ev
                for ev in trajectory_sessions[sid]:
                    merged_evs[(ev.step_index, ev.role, ev.tool_name, ev.timestamp_iso, ev.content)] = ev
                trajectory_sessions[sid] = sorted(
                    merged_evs.values(),
                    key=lambda e: (e.sort_ts, e.step_index, e.role, e.tool_name),
                )
        known_repos_for_traj = {
            it.project
            for it in collected_items
            if it.origin_scope == "workspace" and it.project and not it.project.startswith("global-")
        } | set(commits_by_repo.keys())
        _, repo_trajectories = write_session_trajectory_archives(
            target_dir, trajectory_sessions, known_repos=known_repos_for_traj
        )
        trajectory_stats = (
            len(trajectory_sessions),
            sum(len(v) for v in trajectory_sessions.values()),
        )

    # 스냅샷 본문(시각·감사경고 제외) 사전 조립 -> 이전 스냅샷과 동일 시 COVERAGE_AUDIT 기준선·시각 보존
    decision_digest_count = sum(1 for i in collected_items if i.subcategory in DECISION_DIGEST_SUBCATS)
    total_commits = sum(len(v) for v in commits_by_repo.values())
    ws_disp = _mask_home_username(str(workspace_root)) if sanitize else str(workspace_root)
    tg_disp = _mask_home_username(str(target_dir)) if sanitize else str(target_dir)
    manifest_core: dict[str, object] = {
        "workspace_root": ws_disp,
        "target_dir": tg_disp,
        "total_count": len(collected_items),
        "decision_digest_count": decision_digest_count,
        "extracted_prompt_count": len(prompt_records),
        "preserved_prompt_count": preserved_prompt_count,
        "trajectory_session_count": trajectory_stats[0],
        "trajectory_event_count": trajectory_stats[1],
        "git_commit_count": total_commits,
        "redaction_stats": redaction_stats if sanitize else {},
        "counts_by_category": {
            cat: sum(1 for i in collected_items if i.category == cat)
            for cat in CATEGORY_META
        },
        "counts_by_hierarchy": {
            lk: sum(1 for i in collected_items if i.hierarchy_layer == lk)
            for lk in HIERARCHY_LAYER_META
        },
        "items": [asdict(i) for i in collected_items],
    }
    prev_core = (
        {k: v for k, v in prev_m.items() if k not in {"generated_at", "audit_warnings"}}
        if prev_m is not None
        else None
    )
    base_snapshot_unchanged = prev_core == manifest_core

    # 저장소별 L0~L4 디렉터리(by-repo/), 완전성 감사, 레퍼런스, 통합 L0~L4 디렉터리(prompt-hierarchy/) 생성
    write_by_repo_structure_and_decisions_index(
        target_dir,
        workspace_root,
        collected_items,
        prompt_records,
        commits_by_repo=commits_by_repo,
        repo_trajectories=repo_trajectories,
    )
    _, audit_warnings = generate_coverage_audit_markdown(
        target_dir=target_dir,
        workspace_root=workspace_root,
        items=collected_items,
        prompt_count=len(prompt_records),
        preserved_prompt_count=preserved_prompt_count,
        commits_by_repo=commits_by_repo,
        prev_stats=prev_stats,
        include_global=include_global,
        redaction_stats=redaction_stats if sanitize else None,
        trajectory_stats=trajectory_stats,
        collected_sources=seen_sources,
        preserve_if_unchanged=base_snapshot_unchanged,
    )
    write_references_directory(target_dir, workspace_root=workspace_root)
    write_prompt_hierarchy_directory(target_dir, collected_items, prompt_records, commits_by_repo)
    write_prompt_hierarchy_markdown(target_dir, collected_items, len(prompt_records), commits_by_repo)

    # INDEX.md 및 MANIFEST.json 기록
    index_path = generate_index_markdown(
        target_dir,
        workspace_root,
        collected_items,
        prompt_count=len(prompt_records),
        include_global=include_global,
        trajectory_stats=trajectory_stats,
    )
    manifest_data: dict[str, object] = {
        "generated_at": datetime.now().astimezone().isoformat(),
        **manifest_core,
        "audit_warnings": audit_warnings,
    }
    prev_without_ts = (
        {k: v for k, v in prev_m.items() if k != "generated_at"}
        if prev_m is not None
        else None
    )
    new_without_ts = {k: v for k, v in manifest_data.items() if k != "generated_at"}
    if not (
        prev_without_ts == new_without_ts
        and manifest_path.is_file()
        and not manifest_path.is_symlink()
    ):
        _write_text_atomic_if_changed(
            manifest_path,
            json.dumps(manifest_data, ensure_ascii=False, indent=2),
        )

    # 이전 실행의 비활성 잔여 파일 및 임시 산출물 선별 정리
    active_flat_names = {it.flat_filename for it in collected_items}
    _clean_previous_managed_files(
        target_dir,
        manifest_path,
        clean_all=clean_all,
        keep_flat_names=active_flat_names,
        prev_managed_flat_names=prev_managed_flat_names,
        include_global=include_global,
    )

    if git_snapshot or git_push:
        committed = commit_local_git_snapshot(
            target_dir,
            len(collected_items),
            len(prompt_records),
            total_commits,
            push_remote=git_push,
        )
        if committed:
            print("📸 로컬 Git 스냅샷 커밋 완료 (~/central-docs)")
        else:
            print("📦 로컬 Git 스냅샷: 변경 사항 없음 (커밋 생략)")

    if notify and audit_warnings:
        send_macos_notification("central-docs 감사 경고", "; ".join(audit_warnings))

    return collected_items, len(prompt_records), index_path, manifest_path


def run_keyword_search(target_dir: Path, keyword_raw: str) -> None:
    """
    역할:
        `MANIFEST.json`에 기록된 수집 파일/원본 경로 목록과
        `prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl`의 프롬프트 본문에서 키워드를 NFC 정규화 후 대소문자 구분 없이 검색합니다.
    매개변수:
        target_dir (Path): 중앙 수집 폴더 경로 (~/central-docs)
        keyword_raw (str): 검색할 키워드 문자열
    반환값:
        None (검색 결과를 터미널에 출력)
    """
    manifest_file = target_dir / "MANIFEST.json"
    if not manifest_file.is_file():
        print(f"⚠️ '{manifest_file}' 파일이 없습니다. 먼저 수집을 1회 실행해 주세요.")
        return

    try:
        data = json.loads(manifest_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("MANIFEST.json root is not an object")
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        print(f"⚠️ '{manifest_file}' 파일을 읽거나 파싱할 수 없습니다. 수집을 다시 실행해 주세요.")
        return

    keyword = _nfc(keyword_raw).lower()
    matches = [
        it for it in data.get("items", [])
        if isinstance(it, dict)
        and (
            keyword in _nfc(str(it.get("flat_filename", ""))).lower()
            or keyword in _nfc(str(it.get("source_path", ""))).lower()
            or keyword in _nfc(str(it.get("project", ""))).lower()
            or keyword in _nfc(str(it.get("category", ""))).lower()
        )
    ]

    print(f"🔎 [파일/경로 검색] '{keyword_raw}' 결과: {len(matches)}건")
    for m in matches:
        print(f"  • [{m.get('category', '-')}/{m.get('subcategory', '-')}] {m.get('flat_filename', '-')}")
        print(f"    ↳ 프로젝트 : {m.get('project', '-')}")
        print(f"    ↳ 원본 경로: {m.get('source_path', '-')}")

    dataset_file = target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl"
    if dataset_file.is_file():
        prompt_matches = []
        with dataset_file.open("r", encoding="utf-8") as f:
            for line in f:
                with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                    rec = json.loads(line)
                    if keyword in _nfc(rec.get("prompt_text", "")).lower() or keyword in _nfc(rec.get("project", "")).lower():
                        prompt_matches.append(rec)

        print(f"\n💬 [프롬프트 본문 검색] '{keyword_raw}' 결과: {len(prompt_matches)}건")
        for pm in prompt_matches[:20]:
            preview = pm["prompt_text"].replace("\n", " ")[:120]
            suffix = "..." if len(pm["prompt_text"]) > 120 else ""
            print(f"  • [{pm['timestamp_iso']}] ({pm['tool']} | {pm['project']})")
            print(f"    ↳ 내용: {preview}{suffix}")
            print(f"    ↳ 출처: {pm['source_path']} (session: {pm['session_id']})")
        if len(prompt_matches) > 20:
            print(f"  ... 외 {len(prompt_matches) - 20}건 (전체 내용은 prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md 참조)")

    traj_data_dir = target_dir / "trajectories" / "data"
    if traj_data_dir.is_dir():
        traj_matches = []
        for jf in sorted(traj_data_dir.glob("*.jsonl")):
            with contextlib.suppress(OSError), jf.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError):
                        ev = json.loads(line)
                        if ev.get("role") == "user":
                            continue
                        if (
                            keyword in _nfc(str(ev.get("content", ""))).lower()
                            or keyword in _nfc(str(ev.get("tool_name", ""))).lower()
                        ):
                            traj_matches.append(ev)

        print(f"\n⚙️ [세션 응답·생성 프롬프트·실행 기록 검색 (L4)] '{keyword_raw}' 결과: {len(traj_matches)}건")
        for tm in traj_matches[:20]:
            body = str(tm.get("content", ""))
            preview = body.replace("\n", " ")[:120]
            suffix = "..." if len(body) > 120 else ""
            role_tag = f"{tm.get('role')}:{tm.get('tool_name')}" if tm.get("tool_name") else str(tm.get("role"))
            print(f"  • [{tm.get('timestamp_iso')}] ({tm.get('tool')} | {role_tag} | {tm.get('project')})")
            print(f"    ↳ 내용: {preview}{suffix}")
            print(f"    ↳ 세션: {tm.get('session_id')} (step: {tm.get('step_index')})")
        if len(traj_matches) > 20:
            print(f"  ... 외 {len(traj_matches) - 20}건 (전체 내용은 trajectories/README.md 참조)")


def run_self_tests(verbose: bool = False) -> None:
    """
    역할:
        동일 디렉터리에 위치한 `test_central_docs_collector.py` 단위/통합 테스트 스위트를 실행합니다.
        코드 수정 후 수동 실행 시 분류기나 보안 필터, 주석 명세표가 깨졌으면 수집 전에 즉시 감지하여 중단합니다.
    매개변수:
        verbose (bool): True이면 상세 테스트 로그를 출력하고 즉시 종료(`--test` 모드),
                        False이면 조용히 실행하고 통과 여부만 확인(기본 사전 검증 모드)
    반환값:
        None (실패 시 비정상 종료 코드로 프로세스 종료)
    """
    test_file = Path(__file__).resolve().parent / "test_central_docs_collector.py"
    if not test_file.is_file():
        return

    cmd = [sys.executable, "-m", "unittest"]
    if verbose:
        cmd.append("-v")
    cmd.append(test_file.name)

    if verbose:
        res = subprocess.run(cmd, cwd=test_file.parent, check=False)
        raise SystemExit(res.returncode)

    res = subprocess.run(cmd, cwd=test_file.parent, capture_output=True, text=True, check=False)  # ---- 23
    if res.returncode != 0:
        print("❌ 사전 검증 테스트(test_central_docs_collector.py) 실패! 수집을 중단합니다:\n")
        print(res.stderr or res.stdout)
        raise SystemExit(res.returncode)
    print("✅ 사전 검증 테스트(test_central_docs_collector.py) 통과")


def build_arg_parser() -> argparse.ArgumentParser:
    """
    역할:
        명령줄 인자(CLI Arguments) 파서를 생성하고 반환합니다.
    반환값:
        argparse.ArgumentParser: 구성된 CLI 인자 파서 객체
    """
    parser = argparse.ArgumentParser(
        description="소프트웨어 설계·구현·운영·보안 결정사항 및 AI(Claude/Antigravity/Prompt/Skill/Hook) 자산 중앙 수집기"
    )
    parser.add_argument(
        "-w", "--workspace",
        type=Path,
        default=DEFAULT_WORKSPACE_DIR,
        help=f"스캔할 워크스페이스 루트 경로 (기본값: {DEFAULT_WORKSPACE_DIR})",
    )
    parser.add_argument(
        "-t", "--target",
        type=Path,
        default=None,
        help=f"수집된 파일을 저장할 중앙 폴더 (기본값: {DEFAULT_TARGET_DIR})",
    )
    parser.add_argument(
        "-f", "--find",
        type=str,
        default=None,
        help="수집된 파일명·원본 경로 또는 과거 프롬프트 내용에서 키워드를 즉시 검색",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="단위/통합 테스트(test_central_docs_collector.py)만 단독 실행",
    )
    parser.add_argument(
        "--skip-test",
        action="store_true",
        help="수집 전 자동 사전 검증 테스트 생략",
    )
    parser.add_argument(
        "--no-global",
        action="store_true",
        help="글로벌 경로(~/.claude, ~/.gemini/antigravity*) 스캔 및 프롬프트 추출 제외",
    )
    parser.add_argument(
        "--include-tasks",
        action="store_true",
        default=True,
        help="backlog/decisions 외에 backlog/tasks 카드들도 함께 수집 (기본값: True)",
    )
    parser.add_argument(
        "--no-tasks",
        action="store_true",
        help="backlog/tasks 및 completed 태스크 카드를 수집에서 제외",
    )
    parser.add_argument(
        "--clean-all",
        action="store_true",
        help="중앙 폴더의 모든 기존 파일을 비우고 처음부터 새로 수집",
    )
    parser.add_argument(
        "--git-snapshot",
        action="store_true",
        help="수집 완료 후 중앙 폴더(~/central-docs)에 로컬 Git 스냅샷 자동 커밋 (변경 시에만)",
    )
    parser.add_argument(
        "--git-push",
        action="store_true",
        help="--git-snapshot 커밋 후 origin 원격 저장소가 설정되어 있으면 자동 push (Private 원격 권장)",
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help="사전 테스트 실패·누락 경고·단조감소 발생 시 macOS 알림 전송",
    )
    parser.add_argument(
        "--install-launchd",
        action="store_true",
        help="macOS launchd 백그라운드 자동 수집 에이전트 설치/갱신 (기본 3시간 주기)",
    )
    parser.add_argument(
        "--uninstall-launchd",
        action="store_true",
        help="macOS launchd 백그라운드 자동 수집 에이전트 해제 및 plist 파일 제거",
    )
    parser.add_argument(
        "--launchd-status",
        action="store_true",
        help="macOS launchd 백그라운드 에이전트 등록 상태 및 최근 로그 확인",
    )
    parser.add_argument(
        "--no-sanitize",
        action="store_true",
        help="공개용 다계층 민감정보·법적위험 정화 필터를 비활성화하고 원본 그대로 수집",
    )
    parser.add_argument(
        "--launchd-interval",
        type=int,
        default=10800,
        help="--install-launchd 실행 주기(초, 기본값: 10800 = 3시간, 최소 60초)",
    )
    return parser


def main() -> None:
    """
    역할:
        프로그램 메인 진입점입니다.
        CLI 옵션을 해석하여 단독 테스트(`--test`), launchd 관리, 키워드 검색(`-f`), 또는 전체 수집(`collect_all`)을 수행합니다.
    반환값:
        None
    """
    args = build_arg_parser().parse_args()  # ---- 24

    if args.test:
        run_self_tests(verbose=True)

    if args.install_launchd:
        install_launchd_agent(
            interval_seconds=args.launchd_interval,
            git_push=args.git_push,
            notify=args.notify,
        )
        return

    if args.uninstall_launchd:
        uninstall_launchd_agent()
        return

    if args.launchd_status:
        raise SystemExit(print_launchd_status())

    workspace_root = args.workspace.expanduser().resolve()
    target_dir = (
        args.target.expanduser().resolve()
        if args.target is not None
        else (workspace_root.parent / "central-docs").resolve()
    )

    if args.find:
        run_keyword_search(target_dir, args.find)
        return

    if not args.skip_test:
        try:
            run_self_tests(verbose=False)
        except SystemExit as exc:
            if args.notify and exc.code not in (0, None):
                send_macos_notification("central-docs 테스트 실패", "사전 검증 테스트가 실패하여 수집을 중단했습니다.")
            raise

    print(f"🔍 스캔 시작 워크스페이스: {workspace_root}")
    if not args.no_global:
        print(f"🌐 글로벌 AI 경로 포함  : {CLAUDE_HOME}, {GEMINI_HOME}, {CODEX_HOME}, {CURSOR_HOME}")
    print(f"📂 중앙 저장소 대상 경로: {target_dir}\n")

    items, prompt_count, index_path, manifest_path = collect_all(
        workspace_root=workspace_root,
        target_dir=target_dir,
        include_global=not args.no_global,
        include_tasks=not args.no_tasks,
        clean_all=args.clean_all,
        git_snapshot=args.git_snapshot or args.git_push,
        git_push=args.git_push,
        notify=args.notify,
        sanitize=not args.no_sanitize,
    )

    print("📊 [관점별 수집 현황]")
    for cat_key, (cat_title, _) in CATEGORY_META.items():
        cat_items = [i for i in items if i.category == cat_key]
        md_cnt = sum(1 for i in cat_items if i.extension == ".md")
        non_md_cnt = len(cat_items) - md_cnt
        print(f"  - {cat_title:<36}: 총 {len(cat_items):>3}개 (MD {md_cnt:>3}개 / 비-MD {non_md_cnt:>3}개)")

    if not args.no_global:
        print("\n💬 [프롬프트 전수 추출 결과]")
        print(f"  - Claude · Antigravity · Codex · Cursor 통합 고유 프롬프트: 총 {prompt_count:,}건 추출 완료")
        print(f"  - 전체 시계열 마크다운: {target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md'}")
        print(f"  - Claude 프로젝트별  : {target_dir / 'prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md'}")
        print(f"  - Antigravity 세션별 : {target_dir / 'prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md'}")
        print(f"  - Codex · Cursor 모음: {target_dir / 'prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md'}")
        print(f"  - 통합 JSONL 데이터셋 : {target_dir / 'prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl'}")
        print(f"  - 공개 쇼케이스 대문  : {target_dir / 'prompts' / 'README.md'}")
        print(f"  - L4 세션 실행 궤적   : {target_dir / 'trajectories' / 'README.md'}")

    print(f"\n✨ 완료! 총 {len(items)}개의 파일이 '{target_dir}' (평탄 + by-repo/ 저장소별 폴더)에 수집되었습니다.")
    print(f"   📑 통합 목차 및 출처 인덱스 : {index_path}")
    print(f"   🏛️ 프롬프트 계층 디렉터리   : {target_dir / 'prompt-hierarchy'}")
    print(f"   📚 레퍼런스(Chip Huyen·논문): {target_dir / 'references'}")
    print(f"   📑 프롬프트 계층 요약 인덱스: {target_dir / 'PROMPT_HIERARCHY.md'}")
    print(f"   🧭 저장소별 결정사항 인덱스 : {target_dir / 'DECISIONS_INDEX.md'}")
    print(f"   🛡️ 완전성 · 누락 감사 보고서: {target_dir / 'COVERAGE_AUDIT.md'}")
    print(f"   📂 저장소별 L0~L4 디렉터리  : {target_dir / 'by-repo'}")
    print(f"   🧾 원본 경로 매핑 매니페스트: {manifest_path}")


if __name__ == "__main__":  # pragma: no cover
    main()


# ======== 노트 ========
# 1 시크릿 파일명 차단 목록
#   설명: 환경변수·토큰·OAuth 토큰 파일명은 어떤 경로에서도 수집하지 않는다. 이 집합과 SECRET_SUFFIXES,
#   설명: is_secret_or_blocked()가 함께 시크릿 유출을 막는 불변식이며, 스캐너는 분류 전에 항상 이 검사를 거친다.
#   관련: test_central_docs_collector.py (test_blocks_secret_and_sensitive_files)
#   개념: 불변식, 차단 목록(denylist)
# 2 공개 대비 다계층 민감정보·법적위험·저작권 정화 규칙
#   설명: 프롬프트 및 수집 문서를 공개 저장소로 내보낼 때 발생할 수 있는 개인키·API 시크릿·비공개 Google Drive 링크·
#   설명: 주민등록번호/휴대전화/자격증번호·개인 이메일·사설망 호스트 IP·비속어·로컬 OS 계정명을 수집 사본에서만 정화한다.
#   관련: REDACTION_PATTERNS, PUBLIC_BLOCKED_FILENAMES, sanitize_public_text(), sanitize_collected_file()
# 3 5계층 프롬프트·컨텍스트 계층구조 정의
#   설명: Chip Huyen(AI Engineering, 2025) 및 Wallace(2024)·Packer(2023)·Chen(2025)·Bouzenia(2025)·Mei(2025) 논문에 근거해
#   설명: 수집 자산을 L0(전역규칙) -> L1(저장소규범/ADR/메모리) -> L2(스킬/훅) -> L3(프롬프트/플랜/태스크) -> L4(실행궤적/커밋)로 분류한다.
#   관련: HIERARCHY_LAYER_META, HIERARCHY_REFERENCES, classify_hierarchy_layer()
# 4 레퍼런스 라이브러리 및 통합 프롬프트 계층 디렉터리
#   설명: Chip Huyen 공식 저서·GitHub·블로그·도구 링크와 핵심 논문을 references/에 자동 생성(커스텀 파일 보존)하고,
#   설명: prompt-hierarchy/00-L0..04-L4/ 아래 계층 규약·템플릿(LAYER_SPEC.md)과 전수 목록(LAYER_INDEX.md)을 영구 저장한다.
#   관련: CHIP_HUYEN_REFERENCES, HIERARCHY_LAYER_SPECS, write_references_directory(), write_prompt_hierarchy_directory()
# 5 로컬 비공개 치환 사전 분리
#   설명: 제3자 실명이나 타겟 기업명 문자열을 공개 저장소 코드(central-docs-collector.py) 안에 직접 적으면 코드 자체가
#   설명: 민감 문자열을 노출하게 되므로, git 외부 비공개 경로(~/.config/coralstay/central-docs-redaction.json)에서 읽는다.
#   관련: REDACTION_CONFIG_PATH, load_custom_redaction_rules()
# 6 240바이트 초과 시 해시 접미사
#   설명: macOS APFS 파일명 255B 제한 때문에 UTF-8 기준 240B를 넘으면 `~{sha1 앞 8자리}{확장자}`를 붙여 잘라 낸다.
#   설명: 해시 입력에 origin_scope를 넣어 서로 다른 출처의 같은 상대 경로가 같은 이름으로 합쳐지지 않게 한다.
#   개념: 결정적 이름(deterministic naming), UTF-8 바이트 절단
# 7 외부·노이즈 폴더 제외
#   설명: 외부 레퍼런스/서적 예제 폴더, Git worktree 복제본, OCR 페이지 출력 덤프 및 외부 크롤링 데이터는
#   설명: 엔지니어링 의사결정과 무관하므로 분류 단계에서 제외한다(원문 주석: "외부 레퍼런스/서적 예제 폴더, Git worktree
#   설명: 복제본, OCR 페이지 출력 덤프 및 외부 크롤링 데이터 제외").
#   관련: EXTERNAL_NOISE_DIRS, scan_workspace()의 가지치기(노트 9)
# 8 형제 워크스페이스 자동 포함
#   설명: 기본 워크스페이스(~/githubs)를 스캔할 때만 형제 폴더 github-gardenning도 함께 스캔하고, 그 결과의 프로젝트명은
#   설명: 접두사 github-gardenning으로 고정한다. 임의 -w 경로를 줬을 때는 포함하지 않는다.
#   관련: DEFAULT_WORKSPACE_DIR
# 9 os.walk 제자리 가지치기
#   설명: dirnames를 슬라이스 대입으로 제자리 수정해야 os.walk가 제외 폴더로 내려가지 않는다.
#   설명: 새 리스트를 대입하면 가지치기가 적용되지 않는다. 대규모 워크스페이스 순회 성능의 핵심이다.
#   개념: 가지치기(pruning), 제자리 변경
# 10 Append-only 프롬프트 영구 보존
#   설명: Claude Code(기본 30일)나 Cursor가 오래된 원본 트랜스크립트를 자동 삭제하더라도 직전 ALL_PROMPTS_DATASET.jsonl을
#   설명: 선로드해 합집합 병합함으로써 이미 수집된 사용자 프롬프트가 재수집 시 증발하지 않게 보호한다.
#   관련: load_existing_prompt_records(), extract_all_prompt_records(), _merge_prompt_records()
# 11 붙여넣기 축약본 제외
#   설명: history.jsonl의 `[Pasted text #1 +N lines]` 축약본이 트랜스크립트 원문과 같은 시점(120초 이내)에 이미 존재하면
#   설명: 제외한다. 전문이 보존된 쪽만 남기려는 것이다.
#   관련: extract_all_prompt_records() docstring의 동작 흐름 1)
# 12 중복 제거 시간창
#   설명: 동일 채널은 1초 이내, 서로 다른 채널은 300초 이내의 동일 프롬프트만 중복으로 본다. 이렇게 해야 같은 지시를
#   설명: 사용자가 일부러 반복한 턴은 남기면서 트랜스크립트·history·hook 로그가 겹쳐 기록한 사본만 걸러 낸다.
#   개념: 중복 제거(dedup), 시간창(time window)
# 13 Claude 트랜스크립트 소스
#   설명: ~/.claude/projects/**/*.jsonl과 hooks-logs/transcript_backups가 원문이 보존된 1순위 소스다.
#   설명: 서브에이전트 로그(subagents, agent-*)는 사람이 입력한 프롬프트가 아니므로 읽지 않는다.
#   관련: CLAUDE_HOME, INTERNAL_MESSAGE_PREFIXES
# 14 Antigravity 트랜스크립트 소스
#   설명: brain/<대화ID>/.system_generated/logs 아래 transcript_full.jsonl을 우선, 없으면 transcript.jsonl을 읽는다.
#   설명: history.jsonl의 conversationId -> workspace 매핑으로 프로젝트를 정하고, 없으면 본문의 Active Workspaces 등에서 찾는다.
#   관련: GEMINI_HOME
# 15 Codex·Cursor 프롬프트 추출
#   설명: ~/.codex SQLite(읽기 전용 URI) 및 sessions/*.jsonl, ~/.cursor/projects/*/agent-transcripts/*.jsonl에서
#   설명: Guardian review·시스템 래퍼를 제외한 사용자 프롬프트를 추출해 통합 시계열/JSONL에 병합한다.
#   관련: CODEX_HOME, CURSOR_HOME, _read_sqlite_readonly()
# 16 저장소별 Git 커밋 이력 추출
#   설명: 워크스페이스 내 모든 독립 Git 저장소의 커밋 해시·일시·작성자·서명자(%G?/%GS)·트레일러를 읽어
#   설명: 수동 작업과 AI 작업의 최종 변경 궤적을 L4 GIT_LOG.md에 함께 아카이브한다.
#   관련: extract_git_commit_logs()
# 17 저장소별 by-repo L0~L4 트리 및 결정사항 통합 인덱스
#   설명: 평탄 수집본과 별개로 저장소마다 L0~L4 프롬프트·컨텍스트 계층 폴더와 PROMPTS.md·GIT_LOG.md·REPO_SUMMARY.md를 생성하고
#   설명: 최상위 DECISIONS_INDEX.md 및 PROMPT_HIERARCHY.md에서 ADR·메모리·플랜·규칙·커밋을 한눈에 연결한다.
#   관련: _resolve_repo_bucket(), DECISION_DIGEST_SUBCATS, LEGACY_PROJECT_ALIASES, HIERARCHY_LAYER_META
# 18 완전성 검증 및 단조 증가 불변식 감사
#   설명: 미분류 문서 0건 여부와 직전 MANIFEST 대비 프롬프트/결정 건수 감소 여부를 매 실행마다 검증해
#   설명: COVERAGE_AUDIT.md에 기록하고 --notify 지정 시 macOS 알림으로 즉시 경고한다.
#   관련: generate_coverage_audit_markdown(), send_macos_notification()
# 19 macOS launchd 자가 설치·관리 및 선택적 원격 백업 push
#   설명: --install-launchd/--uninstall-launchd/--launchd-status로 새 맥북에서도 단일 명령으로 백그라운드 스케줄러를
#   설명: 재현·관리할 수 있으며, Private origin 원격이 연결된 경우 --git-push로 로컬 스냅샷을 무인 원격 백업할 수 있다.
#   관련: LAUNCHD_LABEL, LAUNCH_AGENTS_DIR, install_launchd_agent(), uninstall_launchd_agent(), print_launchd_status()
# 20 타겟 폴더 안전 가드레일
#   설명: 타겟 폴더가 워크스페이스·홈·루트 자체이거나 워크스페이스의 상위 또는 하위면 ValueError로 막는다.
#   설명: 관리 파일 정리(_clean_previous_managed_files)가 잘못된 경로에 적용되면 원본 삭제나 재귀 수집이 일어날 수 있다.
#   개념: 가드레일(guardrail), 불변식
# 21 MANIFEST 유실 시 고아 파일 정리
#   설명: MANIFEST.json이 없거나 손상된 경우에도 `{category}__*` 접두사를 가진 비활성 수집본을 지워 재수집 때 쌓이지 않게 한다.
#   설명: clean_all이 아니면 접두사가 맞는 비활성 관리 파일만 지우고 그 밖의 파일은 건드리지 않는다.
# 22 수집 파이프라인 진입 함수
#   설명: 타겟 검증 -> 스캔 -> 원자적 평탄화 동기화 -> 프롬프트·궤적 추출 -> 인덱스·매니페스트 기록 -> 비활성 잔여물 정리 순서로 진행한다.
#   관련: 파일 위 실행 흐름도 Step 0~5
# 23 수집 전 사전 테스트 게이트
#   설명: 기본 실행은 수집 전에 test_central_docs_collector.py를 조용히 돌리고, 실패하면 수집을 중단하고 같은 종료 코드로 끝낸다.
#   설명: 분류기나 보안 필터가 깨진 채로 중앙 폴더를 덮어쓰지 않게 하는 안전장치다(--skip-test로 생략 가능).
#   관련: test_central_docs_collector.py
# 24 프로그램 진입점
#   설명: CLI 인자를 해석해 --test(테스트만), -f/--find(키워드 검색), 기본(전체 수집) 중 하나를 수행한다.
#   관련: build_arg_parser(), collect_all()
