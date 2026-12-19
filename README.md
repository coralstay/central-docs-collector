# central-docs-collector

`~/githubs`(및 형제 `~/github-gardenning`) 워크스페이스의 설계·운영·보안·의사결정 문서·Git 커밋 이력과
4대 글로벌 AI 경로(`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`)의 전역 규칙·메모리·플랜·스킬·훅·프롬프트 기록을
`~/central-docs`에 **평탄 사본 + L0~L4 프롬프트 계층 기반 `by-repo/<저장소>/` 트리**로 통합 수집하는 단일 Python 명령줄 인터페이스(Command-Line Interface)입니다.

## 시스템 아키텍처

```mermaid
flowchart LR
    Repos["~/githubs · ~/github-gardenning<br/>설계·운영·ADR·Git 이력"] --> San["6계층 민감정보·법적위험 정화 필터<br/>자격증명 · 개인정보 · 저작권 · 로컬 경로"]
    AI["~/.claude · ~/.gemini<br/>~/.codex · ~/.cursor"] --> San
    San --> Flat["~/central-docs/ 평탄 사본<br/>INDEX.md · MANIFEST.json · COVERAGE_AUDIT.md"]
    San --> Layers["by-repo/{저장소}/ (L0~L4 트리)<br/>prompts/ · trajectories/ · prompt-hierarchy/"]
```

## 저장소 구조

```text
central-docs-collector/
├── central-docs-collector.py                # 실행 진입점 (~/githubs/bin/central-docs 심볼릭 링크 대상)
├── collector/                               # 수집·분류·5계층 인덱싱·6계층 정화 필터 핵심 모듈
├── test_*.py (11개 스위트)                  # 단위·행위·차분·변이·속성 기반 검증 테스트
└── docs/docsync/                            # docsync 사실 원장 및 증거 매니페스트
```

## 주요 산출물 (`~/central-docs/`)

- **`trajectories/`** — **L4 AI 세션 실행 궤적 아카이브** (`README.md`, 400 KB 이하 파트 분할 대화·생성 프롬프트·접이식 도구 실행 기록 `sessions/{antigravity,claude}/*.md`, Append-only 승계 및 `central-docs -f` 검색용 정화 Raw 데이터셋 `data/<session_id>.jsonl`)
- **`prompts/`** — GitHub 웹 즉시 열람용 Claude Code · Antigravity 공개 프롬프트 쇼케이스 (`README.md`, 400 KB 이하 월·파트별 분할 마크다운 `claude/*.md` · `antigravity/*.md`, 기계 가독 정화 Raw 데이터셋 `data/{claude-and-antigravity,claude,antigravity,all-tools}.jsonl`)
- **`references/`** — Chip Huyen 공식 저서·GitHub(`aie-book`)·블로그·Ch.5 도구 링크 15종(`chip-huyen-ai-engineering.md`), 핵심 논문 9종(`prompt-hierarchy-papers.md`), 보유 도서·논문 234건 `ISBN-13`·`DOI`·`arXiv` 검증 대장(`verified-library-catalog.md`) 라이브러리 *(사용자 추가 파일 영구 보존)*
- **`prompt-hierarchy/`** — 최상위 통합 5계층 디렉터리(`README.md` + `00-L0`~`04-L4`별 규약·충돌해소·작성 템플릿 `LAYER_SPEC.md` & 전 저장소 목록 `LAYER_INDEX.md`)
- **`PROMPT_HIERARCHY.md`** — L0~L4 프롬프트·컨텍스트 5계층 구조 현황 요약 인덱스
- **`DECISIONS_INDEX.md`** — 저장소별 ADR·Claude 메모리·플랜·마찰·전역규칙·프롬프트·Git 커밋 통합 인덱스
- **`COVERAGE_AUDIT.md`** — 워크스페이스 누락 감사(미분류 문서 0건 확인), 단조 증가 불변식 및 **공개 대비 다계층 민감정보·법적위험 정화 집계** 검증 보고서
- **`by-repo/<저장소>/`** — 저장소별 5계층 트리 (`00-L0-system-policy/` ~ `04-L4-execution-trace/`, `PROMPTS.md`, `GIT_LOG.md`, `REPO_SUMMARY.md`)
- **`INDEX.md` / `MANIFEST.json`** — 전체 6대 관점 마스터 인덱스 및 SHA-256 매니페스트
- **`prompt__EXTRACTED__*` (5종) + `decision__EXTRACTED__CODEX_MEMORIES_GOALS.md`** — 4대 AI 도구 Append-only 영구 보존 프롬프트 & Codex 메모리/목표 아카이브

## 공개 대비 다계층 민감정보 · 법적위험 정화 필터 (기본 활성)

원본 파일(`~/githubs`, `~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`)은 단 1바이트도 수정하지 않고, `~/central-docs`에 수집 사본과 추출 프롬프트를 기록할 때 아래 필터를 자동 적용합니다 (`--no-sanitize`로 비활성화 가능):

1. **보안 자격증명**: PEM 개인키, AWS/GCP/OpenAI/Anthropic/GitHub/Slack API 토큰, URL Basic Auth, Bearer JWT, 고엔트로피 키 대입(`key=...`) 마스킹
2. **개인정보(PIPA)**: 주민등록번호(`PII_RRN`), 휴대전화번호(`PII_PHONE`), 자격증·증명서 발급번호(`PII_CERT_NO`), 개인 이메일(`PII_EMAIL`, 공개용 noreply/example 도메인 보존) 마스킹
3. **저작권 보호**: 비공개 Google Drive 파일·폴더 링크(`GDRIVE_PRIVATE_URL`) 마스킹 및 원서 전수 목차 덤프 아티팩트(`PUBLIC_BLOCKED_FILENAMES`) 수집 차단
4. **로컬 인프라 비식별화**: 로컬 OS 계정명(`/Users/<account>` ➔ `~` / `coralstay`, 파일명 내 `-Users-<account>-` 제거) 및 사설망 호스트 IP(`PRIVATE_IPV4`, CIDR 대역 표기는 보존) 치환
5. **제3자 실명 · 관련 기관 비공개 사전**: 공개 코드에 민감 단어를 하드코딩하지 않도록 로컬 `~/.config/coralstay/central-docs-redaction.json`(`0600`, 수집 차단)에서 치환 규칙을 로드해 마스킹
6. **표현 정화**: 디버깅 중 입력된 과격 표현·비속어(`PROFANITY`)를 문맥 손상 없이 `[감정표현_정제]`로 치환

## 빠른 실행

```bash
# 전체 수집 실행 (사전 단위·통합 검증 테스트 자동 통과 후 수집)
central-docs

# 수동 온디맨드 수집 (기본 권장: 알림 꺼짐, 원할 때만 스냅샷 커밋 및 원격 push)
central-docs --git-snapshot
central-docs --git-snapshot --git-push

# (선택) macOS launchd 주기 실행 설치 / 상태 확인 / 해제 (알림 기본 OFF, --notify 명시 시에만 활성)
central-docs --install-launchd
central-docs --install-launchd --launchd-interval 3600 --git-push
central-docs --launchd-status
central-docs --uninstall-launchd

# 단위·통합·AST 정합성 테스트만 단독 실행
central-docs --test

# 수집된 문서 경로 및 4대 AI 프롬프트 본문 통합 검색 (읽기 전용)
central-docs -f "PostgreSQL"
```

## License

GNU AGPL-3.0-only (see [LICENSE](LICENSE))
