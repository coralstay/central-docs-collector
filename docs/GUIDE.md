---
title: central-docs-collector-guide
description: central-docs-collector 계층 아키텍처·산출물 카탈로그·명령줄 인터페이스 계약·6계층 민감정보 정화 필터·보안 경계 및 로컬 검증 가이드
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# central-docs-collector 상세 가이드

<!-- [왜] 루트 README.md의 간결한 가독성을 유지하면서도 5계층 모듈 구조, ~/central-docs/ 전체 산출물 카탈로그, 명령줄 옵션·종료 코드 계약, 6계층 공개 정화 필터와 보안 경계, 11개 테스트 스위트 정보를 손실 없이 단일 문서로 보존한다. -->
<!-- [동작] central-docs-collector.py와 collector/ 44개 모듈의 실제 계층 경계, CollectCommand 7단계 수집 파이프라인, CLI 옵션·JSON/NDJSON 파이프 봉투 규격, 민감정보 정화·경로 보안 규칙을 코드 기준으로 정리한다. -->
<!-- [확인] ~/githubs/bin/docsync check --strict, ~/githubs/bin/source-header lint --strict, central-docs --test 및 단위 테스트 스위트로 문서 정합성과 동작 계약을 검증한다. -->
<!-- [한계] macOS launchd 백그라운드 스케줄러와 알림 기능은 darwin 환경 전용이며, 원격 지속적 통합 워크플로가 없는 로컬 도구로 오프라인 검증에 한정된다. -->

## 1. 아키텍처와 7단계 수집 파이프라인

`central-docs-collector`는 외부 라이브러리 의존성 없이 Python 3.9 이상 표준 라이브러리만으로 동작하는 6단계 계층형 단방향 비순환 그래프(Directed Acyclic Graph, `L0`~`L5`) 구조로 설계되었습니다.

| 계층 | 주요 모듈 (`collector/`) | 책임 및 의존성 경계 |
| :--- | :--- | :--- |
| **`L0` 커널 (무입출력 순수 상수)** | `config.py`, `models.py`, `paths.py`, `hierarchy_specs.py` | 6대 관점 메타데이터, 분류 집합, `L0`~`L4` 계층 명세, `SHA-256` 락 파일명 계산 등 부작용 없는 불변 상수·모델 |
| **`L1` 순수 도메인** | `classifier.py`, `buckets.py`, `dedup.py`, `redaction.py`, `text_utils.py`, `markdown.py`, `trajectory_formatter.py`, `domain.py` | 파일 분류, 저장소 버킷 귀속, 프롬프트·궤적 결정론 병합, 6계층 텍스트·JSON 정화, 유니코드 정규화(NFC) |
| **`L2` 인프라 · 포트** | `env_paths.py`, `runtime.py`, `locking.py`, `path_security.py`, `filesystem.py`, `io_adapters.py`, `ports.py` | 격리 `RuntimeContext`, `fcntl.flock` 배타 락, `O_NOFOLLOW` 경로·심볼릭 링크 가드, 원자적 쓰기, 읽기 전용 SQLite WAL 어댑터 |
| **`L3` 추출기 · 라이터 · 운영 어댑터** | `scanners.py`, `extractors.py`, `git_extractor.py`, `prompt_extractors.py`, `trajectory_*.py`, `ops.py`, `writers/`(10개 모듈), `adapters.py` | 워크스페이스·4대 글로벌 인공지능 경로 스캔, 프롬프트·Git 커밋·실행 궤적 추출, 평탄·저장소별·인덱스·감사·레퍼런스 산출물 생성, Git 스냅샷·`launchd`·키워드 검색 |
| **`L4` 파이프라인 · 명령줄 인터페이스** | `pipeline.py`, `syncer.py`, `cleanup.py`, `cli.py`, `pipe_render.py` | `CollectCommand` 7단계 오케스트레이션, 타겟 안전 가드레일·정리, POSIX 인자 파싱, `SIGPIPE`/`SIGTERM` 안전 종료, `JSON`/`NDJSON` 파이프 출력 |
| **`L5` 공개 파사드** | `central-docs-collector.py`, `collector/__init__.py` | `~/githubs/bin/central-docs` 심볼릭 링크 진입점, `PEP 562` 지연 로딩 공개 인터페이스 및 하위 호환 심볼 브리지 |

### `CollectCommand` 7단계 수집 파이프라인 (`collector/pipeline.py`)

1. **타겟 경로 검증**: `validate_target_dir`로 홈 디렉터리·상위 경로·대소문자 비구분 파일시스템 충돌을 차단합니다.
2. **배타적 파일 락 획득**: `ExclusiveFileLock`으로 동일 대상 디렉터리(`target_dir`)의 동시 실행을 직렬화합니다.
3. **직전 상태 로드**: 기존 `MANIFEST.json`, 프롬프트 데이터셋, L4 실행 궤적 JSONL을 읽어 Append-only 승계 기준선을 확보합니다.
4. **워크스페이스 및 글로벌 경로 평탄 동기화**: `~/githubs`·`~/github-gardenning` 및 4대 글로벌 인공지능 경로(`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`)를 스캔해 정화·원자 복사합니다.
5. **프롬프트 · Git 이력 · L4 궤적 추출 및 병합**: 4대 도구의 프롬프트, 저장소별 Git 커밋 이력, Antigravity·Claude Code 실행 궤적을 결정론적으로 병합합니다.
6. **뷰 · 인덱스 · 감사 · 매니페스트 기록**: `by-repo/`, `prompt-hierarchy/`, `prompts/`, `trajectories/`, `references/`, `INDEX.md`, `DECISIONS_INDEX.md`, `PROMPT_HIERARCHY.md`, `COVERAGE_AUDIT.md`, `MANIFEST.json`을 변경 시에만 원자적으로 갱신합니다.
7. **잔여 관리 파일 정리 및 스냅샷·알림**: 오래된 관리 아티팩트를 정리하고, 요청된 경우에만 로컬 Git 스냅샷 커밋(`--git-snapshot`), 원격 push(`--git-push`), macOS 알림(`--notify`)을 수행합니다.

## 2. 주요 산출물 카탈로그 (`~/central-docs/`)

| 산출물 경로 | 역할 및 상세 내용 |
| :--- | :--- |
| **`trajectories/`** | **L4 AI 세션 실행 궤적 아카이브** (`README.md`, 400 KB 이하 파트 분할 대화·생성 프롬프트·접이식 도구 실행 기록 `sessions/{antigravity,claude}/*.md`, Append-only 승계 및 `central-docs -f` 검색용 정화 원시 데이터셋 `data/<session_id>.jsonl`) |
| **`prompts/`** | GitHub 웹 즉시 열람용 Claude Code · Antigravity 공개 프롬프트 쇼케이스 (`README.md`, 400 KB 이하 월·파트별 분할 마크다운 `claude/*.md` · `antigravity/*.md`, 기계 가독 정화 원시 데이터셋 `data/{claude-and-antigravity,claude,antigravity,all-tools}.jsonl`) |
| **`references/`** | Chip Huyen 공식 저서·GitHub(`aie-book`)·블로그·Ch.5 도구 링크 15종(`chip-huyen-ai-engineering.md`), 핵심 논문 9종(`prompt-hierarchy-papers.md`), 보유 도서·논문 234건 `ISBN-13`·`DOI`·`arXiv` 검증 대장(`verified-library-catalog.md`) 라이브러리 (사용자 추가 파일 영구 보존, 원문 PDF·HTML 사본 미포함) |
| **`prompt-hierarchy/`** | 최상위 통합 5계층 디렉터리(`README.md` + `00-L0`~`04-L4`별 규약·충돌 해소·작성 템플릿 `LAYER_SPEC.md` 및 전 저장소 목록 `LAYER_INDEX.md`) |
| **`PROMPT_HIERARCHY.md`** | `L0`~`L4` 프롬프트·컨텍스트 5계층 구조 현황 요약 인덱스 |
| **`DECISIONS_INDEX.md`** | 저장소별 아키텍처 결정 기록(Architecture Decision Record, ADR)·Claude 메모리·플랜·마찰·전역 규칙·프롬프트·Git 커밋 통합 인덱스 |
| **`COVERAGE_AUDIT.md`** | 워크스페이스 누락 감사(미분류 문서 0건 확인), 단조 증가 불변식 및 공개 대비 다계층 민감정보·법적위험 정화 집계 검증 보고서 |
| **`by-repo/<저장소>/`** | 저장소별 5계층 트리 (`00-L0-system-policy/` ~ `04-L4-execution-trace/`, `PROMPTS.md`, `GIT_LOG.md`, `REPO_SUMMARY.md`) |
| **`INDEX.md` / `MANIFEST.json`** | 전체 6대 관점(`decision`, `prompt`, `agent`, `skill`, `design`, `ops-sec`) 마스터 인덱스 및 `SHA-256` 매니페스트 |
| **`prompt__EXTRACTED__*` (5종) + `decision__EXTRACTED__CODEX_MEMORIES_GOALS.md`** | 4대 AI 도구 Append-only 영구 보존 프롬프트(통합 시계열, Claude 프로젝트별, Antigravity 세션별, Codex·Cursor 모음, 통합 JSONL) 및 Codex 메모리/목표 아카이브 |

### L0~L4 프롬프트 · 컨텍스트 5계층 분류 체계 (`collector/hierarchy_specs.py`)

| 계층 디렉터리 | 계층 명칭 | 수집 대상 |
| :--- | :--- | :--- |
| `00-L0-system-policy/` | L0 · System / Constitution | 전역 소유권 규칙, 보안 정책, 지속적 통합·운영 가드레일 |
| `01-L1-repo-context/` | L1 · Developer Spec & Long-Term Memory | `CLAUDE.md`/`AGENTS.md`, 아키텍처 결정 기록, 설계서, 장기 메모리, 워크스페이스 단일 정본(`.tsv`) |
| `02-L2-skills-tools/` | L2 · Skills · Commands · Hooks | 스킬(`SKILL.md`), 슬래시 커맨드, 훅 스크립트, 커스텀 에이전트 정의 |
| `03-L3-intent-prompts/` | L3 · User Intent & Working Plans | 4대 AI 도구 사용자 프롬프트(영구 병합), 플랜, 브레인 산출물, 백로그 태스크·초안 |
| `04-L4-execution-trace/` | L4 · Execution Trace & Evidence | Git 커밋 이력, 시행착오 기록, 실행 궤적, 파이프라인·누락 감사 로그 |

## 3. 명령줄 인터페이스 계약 (`collector/cli.py`)

- **진입점 및 버전**: `~/githubs/bin/central-docs` -> `central-docs-collector.py` (`central-docs 2.0.0`)
- **표준 준수**: POSIX.1-2024 XBD Ch.12.2 Guideline 10 단독 `--` 옵션 종료 구분자, `SIGPIPE` 무트레이스백 종료(`141`), `SIGTERM` 원자 쓰기 정리 종료(`143`), `NO_COLOR` 환경변수.

### 옵션 사전

| 옵션 | 기본값 | 동작 |
| :--- | :--- | :--- |
| `-V`, `--version` | — | 버전(`central-docs 2.0.0`) 출력 후 종료 |
| `-w`, `--workspace PATH` | `~/githubs` | 스캔할 워크스페이스 루트 경로 지정 |
| `-t`, `--target PATH` | `~/central-docs` | 수집된 산출물을 기록할 중앙 대상 디렉터리 지정 |
| `-f`, `--find QUERY` | — | 수집된 파일명·원본 경로·프롬프트·L4 궤적 본문에서 키워드 읽기 전용 검색 |
| `--test` | `False` | 사전 검증 단위·통합 스위트(`test_central_docs_collector.py`)만 단독 실행 |
| `--skip-test` | `False` | 수집 전 자동 사전 검증 테스트 생략 |
| `--no-global` | `False` | 4대 글로벌 AI 경로 스캔 및 프롬프트·궤적 추출 제외 |
| `--include-tasks` / `--no-tasks` | `True` | `backlog/tasks` 및 완료 태스크 카드 포함 또는 제외 |
| `--clean-all` | `False` | 대상 폴더의 기존 관리 파일을 비우고 전체 재수집 |
| `--git-snapshot` | `False` | 수집 완료 후 대상 폴더에 로컬 Git 스냅샷 커밋(변경 시에만) |
| `--git-push` | `False` | `--git-snapshot` 커밋 후 `origin` 원격 저장소 자동 push(비공개 원격 권장) |
| `--notify` | `False` | 사전 테스트 실패·누락 경고·단조 감소 시 macOS 알림 전송(기본 꺼짐) |
| `--no-sanitize` | `False` | 공개 정화 필터 비활성화(비정화 출력 파일 권한을 `0600`으로 제한) |
| `--format {text,json,ndjson}` | `text` | 표준 출력 형식 선택(`json`·`ndjson`은 5키 파이프 봉투 출력) |
| `--json` | `False` | `--format json` 단축 옵션 (`RFC 8259` JSON 파이프 봉투) |
| `--launchd-interval SEC` | `10800` | `--install-launchd` 주기(초, 최소 `60`초, 미만 시 종료 코드 `2`) |
| `--install-launchd` | `False` | macOS `launchd` 백그라운드 자동 수집 에이전트 설치·갱신(상호배타) |
| `--uninstall-launchd` | `False` | macOS `launchd` 에이전트 해제 및 `plist` 파일 제거(상호배타) |
| `--launchd-status` | `False` | macOS `launchd` 등록 상태 및 최근 로그 확인(상호배타) |

### 종료 코드 및 기계 판독 출력 계약

| 종료 코드 | 의미 |
| :--- | :--- |
| `0` | 정상 완료 |
| `1` | 테스트 실패, 검색 미일치·오류, 런타임 또는 입출력 오류 |
| `2` | 잘못된 인자, 빈 `-f` 검색어, 존재하지 않는 워크스페이스, 비-디렉터리 타겟, 60초 미만 `launchd` 주기 |
| `130` | `SIGINT` 사용자 중단 |
| `141` | `SIGPIPE` 조기 파이프 닫힘(트레이스백 없이 안전 종료) |
| `143` | `SIGTERM` 수신 후 원자 쓰기 정리 완료 종료 |

`--json` 또는 `--format ndjson` 사용 시 `collector/pipe_render.py`가 `schema_version`, `tool`(`central-docs`), `command`, `verdict`를 포함한 표준 5키 파이프 봉투를 `stdout`에 출력하며 진행 로그는 `stderr`로 분리합니다.

```bash
# JSON / NDJSON 파이프 사용 예시
central-docs --launchd-status --json
central-docs -f decision --format ndjson | jq -r '.path'
```

## 4. 공개 대비 6계층 민감정보 · 법적위험 정화 필터 및 보안 경계

원본 파일(`~/githubs`, `~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`)은 단 1바이트도 수정하지 않으며, `~/central-docs`에 수집 사본과 추출 프롬프트를 기록할 때 아래 6계층 정화 필터를 기본 적용합니다(`--no-sanitize`로 비활성화 가능).

1. **보안 자격증명**: PEM 개인키(PGP 및 절단 PEM 포함 선형 `O(N)` 스캔), AWS/GCP/OpenAI/Anthropic/GitHub/Slack API 토큰, URL Basic Auth, Bearer JWT, 고엔트로피 키 대입(`key=...`) 마스킹.
2. **개인정보(PIPA)**: 주민등록번호(`PII_RRN`), 휴대전화번호(`PII_PHONE`), 자격증·증명서 발급번호(`PII_CERT_NO`), 개인 이메일(`PII_EMAIL`, 공개용 `noreply`/`example` 도메인 보존) 마스킹.
3. **저작권 보호**: 비공개 Google Drive 파일·폴더 링크(`GDRIVE_PRIVATE_URL`) 마스킹 및 원서 전수 목차 덤프 아티팩트(`PUBLIC_BLOCKED_FILENAMES`) 수집 차단.
4. **로컬 인프라 비식별화**: 로컬 운영체제 계정명(`/Users/<account>` -> `~` / `coralstay`, 퍼센트 인코딩·파일명 내 `-Users-<account>-` 제거) 및 사설망 호스트 IP(`PRIVATE_IPV4`, `RFC 1918`, CIDR 대역 표기 보존) 치환.
5. **제3자 실명 · 관련 기관 비공개 사전**: 공개 코드에 민감 단어를 하드코딩하지 않도록 로컬 `~/.config/coralstay/central-docs-redaction.json`(`0600`, 수집 차단)에서 치환 규칙을 로드해 NFC 정규화 1-pass로 마스킹.
6. **표현 정화**: 디버깅 중 입력된 과격 표현·비속어(`PROFANITY`)를 문맥 손상 없이 `[감정표현_정제]`로 치환.

### 파일시스템 · 권한 · 격리 보안 경계 (`collector/path_security.py`, `collector/locking.py`, `collector/cleanup.py`)

- **심볼릭 링크 탈출 및 시크릿 차단**: `O_NOFOLLOW` 텍스트 읽기, 상위 디렉터리 포함 심볼릭 링크 최종 대상 검증, 허용 루트 외부 탈출·깨진 링크·비밀 디렉터리 및 백업 격리 파일 자동 차단.
- **자기 경로 정체성 검증**: `REPO_ROOT` 기준 엄격 판별로 외부 저장소의 동명 테스트 파일이 수집기 자기 스크립트로 오분류되어 정화를 우회하는 경로를 차단.
- **타겟 경계 가드레일 및 권한 제한**: 대소문자 비구분 APFS 경로와 홈 상위 경로 충돌 시 수집 거부, `--no-sanitize` 실행 시 출력 파일 권한을 `0600`으로 강제 제한, 프로세스 `umask` 준수.
- **배타 락 및 읽기 전용 어댑터**: 현재 사용자 소유 `0700` 디렉터리 내부 `0600` 락 파일로 `fcntl.flock(LOCK_EX)` 직렬화, SQLite 데이터베이스는 읽기 전용 WAL 모드로만 조회, macOS 알림은 `osascript` 인자 배열 분리로 스크립트 인젝션 차단.

## 5. 로컬 검증 및 테스트 스위트

이 저장소는 원격 지속적 통합 워크플로 없이 로컬 명령줄 검증으로 품질을 유지합니다.

| 검증 명령 | 대상 및 확인 항목 |
| :--- | :--- |
| `central-docs --test` | 핵심 통합·회귀 스위트(`test_central_docs_collector.py`, 33개 테스트, 추상 구문 트리 명세표 검증 포함) |
| `python3 -B -m unittest test_unit_domain_and_cli.py test_unit_security_and_io.py test_unit_writers_ops_and_facade.py` | 도메인·명령줄 인터페이스·보안·입출력·라이터·파사드 빠른 단위 테스트(69개 테스트) |
| `python3 -B -m unittest discover -s . -p 'test_*.py'` | 전체 11개 테스트 스위트(단위, 통합, 행위, 차분, 변이, 속성 기반, 회복탄력성, 보안 Round 5, 아키텍처 품질) |
| `~/githubs/bin/source-header lint --strict .` | 소스 및 문서 파일의 YAML 7필드 머리말과 `[왜][동작][확인][한계]` 4절 준수 확인 |
| `~/githubs/bin/docsync check . --strict` | 매니페스트 v2, 문서 매트릭스, `README.md` 5단 요약·5절 규격, 상대 링크 및 표 정합성 검증 |

### 전체 테스트 스위트 목록 (11종)

- `test_central_docs_collector.py`: 통합 수집, 멱등성, 결정론, 정화 필터, 공개 쇼케이스, L4 궤적, 추상 구문 트리 정합성
- `test_unit_domain_and_cli.py`: `L0`~`L1` 도메인 모듈 및 POSIX/JSON/NDJSON 명령줄 인터페이스 계약 단위 테스트
- `test_unit_security_and_io.py`: 경로 보안, `O_NOFOLLOW`, `fcntl.flock`, 원자적 파일 입출력 단위 테스트
- `test_unit_writers_ops_and_facade.py`: 라이터 서브패키지, `ops.py`, 파사드 브리지 단위 테스트
- `test_advanced_quality.py`: 계층 무입출력 경계, 지연 로딩 격리, `RuntimeContext` 환경 격리 피트니스 테스트
- `test_behavioral_quality.py`: 세션 컴팩션 생존 등 행위 품질 검증
- `test_differential_quality.py`: 정규화·분류·병합 구현 간 차분 검증
- `test_mutation_quality.py`: 보안·정화·가드레일 변이 테스트
- `test_properties_central_docs_collector.py`: 속성 기반(Hypothesis) 불변식 검증
- `test_resilience_quality.py`: 동시 수집, `SIGPIPE`/`SIGTERM`, 권한 오류·타임아웃 회복탄력성 검증
- `test_security_round5.py`: APFS 대소문자 경로 충돌, 락 심볼릭 링크·소유권·권한 보안 회귀 검증

상위 문서: [README.md](../README.md) · [실측 검증 리포트](docsync/VERIFICATION.md) · [라이선스](../LICENSE)
