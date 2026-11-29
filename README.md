# central-docs-collector

`~/githubs`(및 형제 `~/github-gardenning`) 워크스페이스의 설계·운영·보안·의사결정 문서·Git 커밋 이력과
4대 글로벌 AI 경로(`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`)의 전역 규칙·메모리·플랜·스킬·훅·프롬프트 기록을
[`~/central-docs`](file:///Users/flynn_macpro/central-docs)에 **평탄 사본 + L0~L4 프롬프트 계층 기반 `by-repo/<저장소>/` 트리**로 통합 수집하는 단일 Python CLI입니다.

## 주요 산출물 (`~/central-docs/`)

- **`references/`** — Chip Huyen 공식 저서·GitHub(`aie-book`)·블로그·Ch.5 도구 링크 15종(`chip-huyen-ai-engineering.md`) 및 핵심 논문 9종(`prompt-hierarchy-papers.md`) 라이브러리 *(사용자 추가 파일 영구 보존)*
- **`prompt-hierarchy/`** — 최상위 통합 5계층 디렉터리(`README.md` + `00-L0`~`04-L4`별 규약·충돌해소·작성 템플릿 `LAYER_SPEC.md` & 전 저장소 목록 `LAYER_INDEX.md`)
- **`PROMPT_HIERARCHY.md`** — L0~L4 프롬프트·컨텍스트 5계층 구조 현황 요약 인덱스
- **`DECISIONS_INDEX.md`** — 저장소별 ADR·Claude 메모리·플랜·마찰·전역규칙·프롬프트·Git 커밋 통합 인덱스
- **`COVERAGE_AUDIT.md`** — 워크스페이스 누락 감사(미분류 문서 0건 확인) 및 단조 증가 불변식 검증 보고서
- **`by-repo/<저장소>/`** — 저장소별 5계층 트리 (`00-L0-system-policy/` ~ `04-L4-execution-trace/`, `PROMPTS.md`, `GIT_LOG.md`, `REPO_SUMMARY.md`)
- **`INDEX.md` / `MANIFEST.json`** — 전체 6대 관점 마스터 인덱스 및 SHA-256 매니페스트
- **`prompt__EXTRACTED__*` (5종) + `decision__EXTRACTED__CODEX_MEMORIES_GOALS.md`** — 4대 AI 도구 Append-only 영구 보존 프롬프트 & Codex 메모리/목표 아카이브

## 빠른 실행

```bash
# 전체 수집 실행 (사전 검증 테스트 26건 자동 통과 후 수집)
central-docs

# launchd / 주기 실행용: 로컬 Git 스냅샷 자동 커밋 + 경고 시 macOS 알림 (+ 선택적 원격 push)
central-docs --git-snapshot --notify
central-docs --git-snapshot --git-push --notify

# macOS launchd 백그라운드 자동 수집 설치 / 상태 확인 / 해제 (기본 3시간 주기)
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
