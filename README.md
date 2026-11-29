# central-docs-collector

소프트웨어 구현·설계·운영·보안 관점의 모든 결정사항(MD 및 비-MD 설정 파일)과 AI 에이전트(**Claude Code · Antigravity/Gemini · Codex · Cursor**)의 지침·전역 규칙·스킬·커맨드·훅·메모리·플랜·프롬프트 기록을 중앙 폴더(`~/central-docs`)에 수집하는 단일 파일 CLI 도구입니다.

수집 결과는 기존 평탄(flat) 사본과 함께 **저장소별 디렉터리(`by-repo/<저장소>/{decisions,prompts/PROMPTS.md,tasks,...}`)**, **저장소별 결정사항 통합 목차(`DECISIONS_INDEX.md`)**, **통합 인덱스(`INDEX.md`, `MANIFEST.json`)**로 자동 생성됩니다.

## 빠른 실행

```bash
# 전체 수집 실행 (사전 단위 테스트 자동 수행)
central-docs
# 또는
python3 ./central-docs-collector.py

# 단위 및 통합 테스트만 단독 실행
central-docs --test

# 키워드 검색 (수집된 문서 + Claude/Antigravity/Codex/Cursor 프롬프트 본문 통합 검색)
central-docs -f "eBPF"
```

## 라이선스

[GNU AGPL-3.0-only](./LICENSE)
